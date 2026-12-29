//! [`Password`]: which octets it holds, shown by the MAC values they give against known
//! answers computed with Python's `hashlib` and `hmac`, its length limit and its `Debug`.
//!
//! The known answers are under passwords of fewer than 14 octets, which a `PBMAC1Calculator`
//! and a `PasswordBasedMACCalculator` refuse where `bouncycastle-digest` is built with its
//! `fips` feature, so each is checked by verifying it ([`is_mac`], [`is_hashed_mac`]), which
//! takes a password of any length in every build and accepts the one value a calculator would
//! have given.
#![cfg(feature = "mac")]

use bouncycastle_core::errors::{KDFError, KeyMaterialError};
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::operator::mac::{
    MACCalculator, MACVerifierProvider, PBMAC1Calculator, PasswordBasedMACCalculator,
    PasswordMACVerifierProvider,
};
use bouncycastle_pkix::operator::{ContentVerifier, MAX_PASSWORD_LEN, Password};

/// HMAC with SHA-256 of a fixed message, under PBKDF2's 32-octet key from `password` with
/// HMAC with SHA-256, a salt of sixteen octets of 7 and 100 iterations.
fn mac(password: &Password) -> [u8; 32] {
    let mut scratch = [0u8; 128];
    let iterations = 100;
    let mut calculator =
        PBMAC1Calculator::<SHA256>::new(password, &[7; 16], iterations, &mut scratch).unwrap();
    calculator.do_update(b"to be authenticated");
    let mut mac = [0u8; 32];
    assert_eq!(calculator.do_final_out(&mut mac).unwrap(), 32);
    mac
}

/// Whether `value` is [`mac`]'s for `password`, of any length, by the verifier of the algorithm
/// identifier a calculator with those parameters writes.
fn is_mac(password: &Password, value: &[u8; 32]) -> bool {
    let long = Password::from_bytes(&[0x70; 32]).unwrap();
    let mut scratch = [0u8; 128];
    let algorithm = PBMAC1Calculator::<SHA256>::new(&long, &[7; 16], 100, &mut scratch)
        .unwrap()
        .algorithm_identifier();
    // The verifier is the calculator's inverse: it accepts what a calculator gave.
    assert_eq!(verified(&long, &algorithm, &mac(&long)), Ok(()));
    match verified(password, &algorithm, value) {
        Ok(()) => true,
        Err(PKIXError::MAC(_)) => false,
        Err(other) => panic!("{other:?}"),
    }
}

fn verified(
    password: &Password,
    algorithm: &bouncycastle_pkix::x509::AlgorithmIdentifier<'_>,
    value: &[u8],
) -> Result<(), PKIXError> {
    let provider = PasswordMACVerifierProvider::new(password);
    let mut verifier = provider.verifier(algorithm, value)?;
    verifier.do_update(b"to be authenticated");
    verifier.do_verify_final()
}

/// The same under `id-PasswordBasedMac`'s key, SHA-256 applied 100 times to the password
/// and the salt: unlike HMAC's key, which is filled out with zeros, it tells a password
/// from the same with a NUL after it.
fn hashed_mac(password: &Password) -> [u8; 32] {
    let mut scratch = [0u8; 128];
    let mut calculator =
        PasswordBasedMACCalculator::<SHA256>::new(password, &[7; 16], 100, &mut scratch).unwrap();
    calculator.do_update(b"to be authenticated");
    let mut mac = [0u8; 32];
    assert_eq!(calculator.do_final_out(&mut mac).unwrap(), 32);
    mac
}

/// Whether `value` is [`hashed_mac`]'s for `password`, of any length, as [`is_mac`] asks it.
fn is_hashed_mac(password: &Password, value: &[u8; 32]) -> bool {
    let long = Password::from_bytes(&[0x70; 32]).unwrap();
    let mut scratch = [0u8; 128];
    let algorithm = PasswordBasedMACCalculator::<SHA256>::new(&long, &[7; 16], 100, &mut scratch)
        .unwrap()
        .algorithm_identifier();
    assert_eq!(verified(&long, &algorithm, &hashed_mac(&long)), Ok(()));
    match verified(password, &algorithm, value) {
        Ok(()) => true,
        Err(PKIXError::MAC(_)) => false,
        Err(other) => panic!("{other:?}"),
    }
}

const TOO_LONG: PKIXError =
    PKIXError::KDF(KDFError::KeyMaterialError(KeyMaterialError::InputDataLongerThanKeyCapacity));

#[test]
fn an_ascii_password_is_its_octets() {
    const MAC: [u8; 32] = [
        0x2D, 0x00, 0x92, 0x5C, 0x2B, 0xC2, 0xD3, 0xCE, 0xEB, 0x43, 0x3C, 0x2E, 0x66, 0x18, 0xF2,
        0x86, 0x39, 0x7E, 0x03, 0xB3, 0x28, 0x72, 0xD8, 0xC7, 0x1C, 0x9E, 0xF1, 0x05, 0xE0, 0xF7,
        0x2B, 0x11,
    ];
    assert!(is_mac(&Password::new("password").unwrap(), &MAC));
    let octets = [0x70, 0x61, 0x73, 0x73, 0x77, 0x6F, 0x72, 0x64];
    assert!(is_mac(&Password::from_bytes(&octets).unwrap(), &MAC));
    assert!(!is_mac(&Password::new("passwore").unwrap(), &MAC));
    // No terminator is added, and one given is part of the password.
    const HASHED_MAC: [u8; 32] = [
        0xAA, 0x75, 0x6D, 0x9C, 0xBC, 0x9B, 0xBB, 0x10, 0x32, 0x4E, 0x2C, 0x85, 0x77, 0xD5, 0x6B,
        0x3A, 0x2C, 0x48, 0x24, 0x29, 0x37, 0x8E, 0x60, 0x2E, 0x3E, 0xFF, 0x37, 0xF4, 0x93, 0xAA,
        0xBC, 0x7D,
    ];
    assert!(is_hashed_mac(&Password::new("password").unwrap(), &HASHED_MAC));
    assert!(!is_hashed_mac(&Password::new("password\0").unwrap(), &HASHED_MAC));
}

#[test]
fn a_password_outside_ascii_is_its_utf8_octets_as_written() {
    // "pässwörd", its two letters outside ASCII each one code point.
    const MAC: [u8; 32] = [
        0xC9, 0xC6, 0x83, 0x31, 0x49, 0x49, 0x11, 0xB9, 0xAD, 0xF1, 0x70, 0x29, 0xA6, 0xC4, 0xC6,
        0x6A, 0x3B, 0xBC, 0x69, 0x0A, 0x2C, 0x47, 0xEC, 0x74, 0x85, 0x6B, 0x8E, 0x92, 0xEB, 0x9F,
        0xA2, 0x7E,
    ];
    assert!(is_mac(&Password::new("p\u{E4}ssw\u{F6}rd").unwrap(), &MAC));
    let octets = [0x70, 0xC3, 0xA4, 0x73, 0x73, 0x77, 0xC3, 0xB6, 0x72, 0x64];
    assert!(is_mac(&Password::from_bytes(&octets).unwrap(), &MAC));
    // The same text with combining diaereses is another password: nothing is normalised.
    assert!(!is_mac(&Password::new("pa\u{308}sswo\u{308}rd").unwrap(), &MAC));
}

#[test]
fn octets_that_are_not_utf8_are_a_password() {
    let password = Password::from_bytes(&[0xFF, 0xFE, 0x00, 0x80]).unwrap();
    assert!(is_mac(
        &password,
        &[
            0xCF, 0x94, 0xAC, 0xCB, 0x61, 0xB3, 0x72, 0xC5, 0x51, 0xBC, 0x52, 0x4E, 0x1D, 0x98,
            0x0C, 0xE9, 0xD0, 0x51, 0xFF, 0x06, 0x91, 0xEB, 0x6B, 0xB9, 0x76, 0xFA, 0xD6, 0x8A,
            0x87, 0x23, 0x87, 0x0D,
        ]
    ));
}

#[test]
fn the_empty_string_is_the_empty_password() {
    const MAC: [u8; 32] = [
        0xCE, 0x23, 0x36, 0x02, 0x0F, 0x27, 0xB1, 0x04, 0x7C, 0xA1, 0xD5, 0x7B, 0x19, 0x20, 0xBF,
        0x9D, 0x61, 0x6C, 0x9B, 0xEF, 0xEA, 0xB1, 0xF2, 0x98, 0x8F, 0xF2, 0x38, 0x38, 0xAB, 0x1D,
        0x7F, 0x19,
    ];
    assert!(is_mac(&Password::new("").unwrap(), &MAC));
    assert!(is_mac(&Password::from_bytes(&[]).unwrap(), &MAC));
    const HASHED_MAC: [u8; 32] = [
        0x87, 0xD0, 0xE8, 0x19, 0x0A, 0x64, 0xC2, 0xF2, 0x07, 0x91, 0xD0, 0xA8, 0x30, 0xE6, 0xB9,
        0x66, 0x91, 0x6A, 0xDD, 0x89, 0x3D, 0x61, 0xEC, 0x4C, 0x0C, 0x02, 0xAB, 0x85, 0x32, 0x49,
        0x7F, 0x52,
    ];
    assert!(is_hashed_mac(&Password::new("").unwrap(), &HASHED_MAC));
    // A NUL is an octet of the password like any other.
    assert!(!is_hashed_mac(&Password::from_bytes(&[0]).unwrap(), &HASHED_MAC));
}

#[test]
fn a_password_is_at_most_128_octets() {
    assert_eq!(MAX_PASSWORD_LEN, 128);
    let longest = Password::new(&"p".repeat(128)).unwrap();
    assert_eq!(mac(&longest), mac(&Password::from_bytes(&[0x70; 128]).unwrap()));
    // The last octet counts.
    let mut other = [0x70; 128];
    other[127] = 0x71;
    assert_ne!(mac(&longest), mac(&Password::from_bytes(&other).unwrap()));

    assert_eq!(Password::new(&"p".repeat(129)).unwrap_err(), TOO_LONG);
    assert_eq!(Password::from_bytes(&[0x70; 129]).unwrap_err(), TOO_LONG);
    // The limit is in octets: 64 two-octet characters fit and 65 do not.
    Password::new(&"\u{E4}".repeat(64)).unwrap();
    assert_eq!(Password::new(&"\u{E4}".repeat(65)).unwrap_err(), TOO_LONG);
}

#[test]
fn debug_shows_nothing_of_the_password() {
    assert_eq!(format!("{:?}", Password::new("correct horse").unwrap()), "Password");
    assert_eq!(format!("{:?}", Password::new("").unwrap()), "Password");
}
