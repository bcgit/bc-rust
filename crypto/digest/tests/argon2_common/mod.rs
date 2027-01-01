//! What the Argon2id test files share.

#![allow(dead_code)]

use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_digest::argon2::{Argon2Params, Argon2id};

/// RFC 9106 Section 5.3's tag, over [`rfc_9106`]'s inputs.
pub const RFC_9106_TAG: &str = "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659";

/// The password and the salt of Section 5.3.
pub const RFC_9106_PASSWORD: [u8; 32] = [1; 32];
pub const RFC_9106_SALT: [u8; 16] = [2; 16];

/// The secret value of Section 5.3.
pub fn rfc_9106_secret() -> KeyMaterial<8> {
    KeyMaterial::from_bytes_as_type(&[3; 8], KeyType::MACKey).unwrap()
}

/// Section 5.3's instance: 32 KiB, 3 passes, 4 lanes, and its associated data.
pub fn rfc_9106(secret: &KeyMaterial<8>) -> Argon2id<'_> {
    Argon2id::new(Argon2Params::new(32, 3, 4).unwrap())
        .with_secret(secret)
        .unwrap()
        .with_associated_data(&[4; 12])
}

/// A password: bytes of unknown entropy.
pub fn password(bytes: &[u8]) -> KeyMaterial<300> {
    KeyMaterial::from_bytes_as_type(bytes, KeyType::Unknown).unwrap()
}

/// An output buffer that holds a key already.
pub fn stale<const N: usize>() -> KeyMaterial<N> {
    KeyMaterial::from_bytes_as_type(&[0xAA; N], KeyType::CryptographicRandom).unwrap()
}
