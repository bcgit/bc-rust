//! Helpers shared by the `hash_drbg_fips_*`, `hmac_drbg_*fips_*` and `ctr_drbg_*fips_*` test
//! binaries.

#![allow(dead_code)]

use bouncycastle_core::traits::RNG;
use bouncycastle_rng::hazmat::NewUninitialized;
use bouncycastle_rng::{
    CTRDRBG_AES128, CTRDRBG_AES128_NoDF, CTRDRBG_AES192, CTRDRBG_AES192_NoDF, CTRDRBG_AES256,
    CTRDRBG_AES256_NoDF, HMACDRBG_SHA256, HMACDRBG_SHA512, HashDRBG_SHA256, HashDRBG_SHA512,
};
use std::panic::{AssertUnwindSafe, catch_unwind};

/// The message `f` panicked with, or `None` if it did not panic.
pub fn panic_message<R>(f: impl FnOnce() -> R) -> Option<String> {
    let payload = catch_unwind(AssertUnwindSafe(f)).err()?;
    Some(match payload.downcast::<String>() {
        Ok(message) => *message,
        Err(payload) => {
            payload.downcast::<&str>().map_or_else(|_| String::new(), |m| m.to_string())
        }
    })
}

/// Every constructor of a Hash_DRBG, over either hash, makes one that generates.
pub fn assert_every_constructor_admitted() {
    let mut out = [0u8; 16];
    assert_eq!(HashDRBG_SHA256::new_from_os().next_bytes_out(&mut out), Ok(16));
    assert_eq!(HashDRBG_SHA512::new_from_os().next_bytes_out(&mut out), Ok(16));
    assert_eq!(HashDRBG_SHA256::default().next_bytes_out(&mut out), Ok(16));
    assert_eq!(HashDRBG_SHA512::default().next_bytes_out(&mut out), Ok(16));
    let _ = HashDRBG_SHA256::new_uninitialized();
    let _ = HashDRBG_SHA512::new_uninitialized();
}

/// Every constructor of a Hash_DRBG, over either hash, panics, naming Hash_DRBG's self-test.
pub fn assert_every_constructor_refused() {
    let refused = |message: Option<String>| {
        let message = message.expect("the constructor panics");
        assert!(message.contains("Hash_DRBG cannot be used"), "{message}");
    };
    refused(panic_message(HashDRBG_SHA256::new_from_os));
    refused(panic_message(HashDRBG_SHA512::new_from_os));
    refused(panic_message(HashDRBG_SHA256::default));
    refused(panic_message(HashDRBG_SHA512::default));
    refused(panic_message(HashDRBG_SHA256::new_uninitialized));
    refused(panic_message(HashDRBG_SHA512::new_uninitialized));
}

/// Every constructor of an HMAC_DRBG, over either hash, makes one that generates.
pub fn assert_every_hmac_drbg_constructor_admitted() {
    let mut out = [0u8; 16];
    assert_eq!(HMACDRBG_SHA256::new_from_os().next_bytes_out(&mut out), Ok(16));
    assert_eq!(HMACDRBG_SHA512::new_from_os().next_bytes_out(&mut out), Ok(16));
    assert_eq!(HMACDRBG_SHA256::default().next_bytes_out(&mut out), Ok(16));
    assert_eq!(HMACDRBG_SHA512::default().next_bytes_out(&mut out), Ok(16));
    let _ = HMACDRBG_SHA256::new_uninitialized();
    let _ = HMACDRBG_SHA512::new_uninitialized();
}

/// Every constructor of an HMAC_DRBG, over either hash, panics, naming HMAC_DRBG's self-test.
pub fn assert_every_hmac_drbg_constructor_refused() {
    let refused = |message: Option<String>| {
        let message = message.expect("the constructor panics");
        assert!(message.contains("HMAC_DRBG cannot be used"), "{message}");
    };
    refused(panic_message(HMACDRBG_SHA256::new_from_os));
    refused(panic_message(HMACDRBG_SHA512::new_from_os));
    refused(panic_message(HMACDRBG_SHA256::default));
    refused(panic_message(HMACDRBG_SHA512::default));
    refused(panic_message(HMACDRBG_SHA256::new_uninitialized));
    refused(panic_message(HMACDRBG_SHA512::new_uninitialized));
}

/// Every constructor of a CTR_DRBG makes one: of every AES key size, with the derivation function,
/// from the operating system too, and without.
pub fn assert_every_ctr_drbg_constructor_admitted() {
    let mut out = [0u8; 16];
    assert_eq!(CTRDRBG_AES128::new_from_os().next_bytes_out(&mut out), Ok(16));
    assert_eq!(CTRDRBG_AES192::new_from_os().next_bytes_out(&mut out), Ok(16));
    assert_eq!(CTRDRBG_AES256::new_from_os().next_bytes_out(&mut out), Ok(16));
    assert_eq!(CTRDRBG_AES128::default().next_bytes_out(&mut out), Ok(16));
    assert_eq!(CTRDRBG_AES192::default().next_bytes_out(&mut out), Ok(16));
    assert_eq!(CTRDRBG_AES256::default().next_bytes_out(&mut out), Ok(16));
    let _ = CTRDRBG_AES128::new_uninitialized();
    let _ = CTRDRBG_AES192::new_uninitialized();
    let _ = CTRDRBG_AES256::new_uninitialized();
    let _ = CTRDRBG_AES128_NoDF::new_uninitialized();
    let _ = CTRDRBG_AES192_NoDF::new_uninitialized();
    let _ = CTRDRBG_AES256_NoDF::new_uninitialized();
}

/// Every constructor of a CTR_DRBG panics, naming CTR_DRBG; the messages.
pub fn assert_every_ctr_drbg_constructor_refused() -> Vec<String> {
    [
        panic_message(CTRDRBG_AES128::new_from_os),
        panic_message(CTRDRBG_AES192::new_from_os),
        panic_message(CTRDRBG_AES256::new_from_os),
        panic_message(CTRDRBG_AES128::default),
        panic_message(CTRDRBG_AES192::default),
        panic_message(CTRDRBG_AES256::default),
        panic_message(CTRDRBG_AES128::new_uninitialized),
        panic_message(CTRDRBG_AES192::new_uninitialized),
        panic_message(CTRDRBG_AES256::new_uninitialized),
        panic_message(CTRDRBG_AES128_NoDF::new_uninitialized),
        panic_message(CTRDRBG_AES192_NoDF::new_uninitialized),
        panic_message(CTRDRBG_AES256_NoDF::new_uninitialized),
    ]
    .into_iter()
    .map(|message| {
        let message = message.expect("the constructor panics");
        assert!(message.starts_with("CTR_DRBG cannot be used"), "{message}");
        message
    })
    .collect()
}
