//! Shared by the `aes_fips_*` tests: one key of each AES key type, made from a fixed key, so that
//! a test can check that the gate admits or refuses all of them alike.

#![allow(dead_code)]

use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_core::hazmat::KeyExpansion;
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::symmetric_key::FromKeyMaterial;
use bouncycastle_symmetric::aes::hazmat::AES128Internal;
use bouncycastle_symmetric::aes::{
    AES128Key, AES192Key, AES256Key, XTS_AES_128_Key, XTS_AES_256_Key,
};
use bouncycastle_symmetric::modes::{Blocks, CBC, CMAC, CTR, GCM, GCM_SIV, KW};

/// `N` bytes of key material of the type `key_type`: 0, 1, 2 and so on, so that the two halves of
/// an XTS key differ, as XTS checks before the gate does.
pub fn material<const N: usize>(key_type: KeyType) -> KeyMaterial<N> {
    let bytes: [u8; N] = core::array::from_fn(|i| i as u8);
    KeyMaterial::<N>::from_bytes_as_type(&bytes, key_type).expect("a valid key")
}

/// An AES-128 GCM key, or why the gate refused it.
pub fn gcm_key() -> Result<AES128Key<GCM>, SymmetricCipherError> {
    AES128Key::<GCM>::from_key_material(&material::<16>(KeyType::SymmetricCipherKey))
}

/// The result of making one key of each kind: every key length, cipher and MAC modes, the key
/// wrap, GCM-SIV, XTS at both key lengths and the raw permutation under `hazmat`, in that order.
pub fn every_key_kind() -> [(&'static str, Result<(), SymmetricCipherError>); 9] {
    let cipher = KeyType::SymmetricCipherKey;
    [
        ("AES128Key<GCM>", gcm_key().map(drop)),
        (
            "AES192Key<CBC<Blocks>>",
            AES192Key::<CBC<Blocks>>::from_key_material(&material::<24>(cipher)).map(drop),
        ),
        ("AES256Key<CTR>", AES256Key::<CTR>::from_key_material(&material::<32>(cipher)).map(drop)),
        ("AES128Key<KW>", AES128Key::<KW>::from_key_material(&material::<16>(cipher)).map(drop)),
        (
            "AES128Key<CMAC>",
            AES128Key::<CMAC>::from_key_material(&material::<16>(KeyType::MACKey)).map(drop),
        ),
        (
            "AES256Key<GCM_SIV>",
            AES256Key::<GCM_SIV>::from_key_material(&material::<32>(cipher)).map(drop),
        ),
        ("XTS_AES_128_Key", XTS_AES_128_Key::from_key_material(&material::<32>(cipher)).map(drop)),
        ("XTS_AES_256_Key", XTS_AES_256_Key::from_key_material(&material::<64>(cipher)).map(drop)),
        (
            "AES128Internal",
            <AES128Internal as KeyExpansion<16>>::new(&material::<16>(cipher)).map(drop),
        ),
    ]
}

/// Asserts that every kind of AES key is refused with `SelfTestNotPassed(status)`.
pub fn assert_every_key_refused(status: bouncycastle_core::fips::SelfTestStatus) {
    for (name, result) in every_key_kind() {
        assert_eq!(result, Err(SymmetricCipherError::SelfTestNotPassed(status)), "{name}");
    }
}

/// Asserts that every kind of AES key can be made.
pub fn assert_every_key_admitted() {
    for (name, result) in every_key_kind() {
        assert_eq!(result, Ok(()), "{name}");
    }
}
