//! Helpers shared by the `ascon_fips_*` test binaries: every Ascon object made in each way it can
//! be, and checks that each one is made, or refused.

#![allow(dead_code)]

use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_core::fips::SelfTestStatus;
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::symmetric_key::{
    AEADInPlaceDecryptionKey, AEADInPlaceEncryptionKey, FromKeyMaterial,
};
use bouncycastle_core::traits::{Hash, HashOneShot, Suspendable, XOF, XOFOneShot, XOFSqueezer};
use bouncycastle_symmetric::ascon::{
    AsconAEAD128Key, AsconCXOF128, AsconHash256, AsconXOF128, SUSPENDED_ASCON_HASH256_STATE_LEN,
};
use bouncycastle_utils::suspendable_state::add_lib_ver;
use std::panic::{AssertUnwindSafe, catch_unwind};

/// ACVP-Server v1.1.0.43, `Ascon-Hash256-SP800-232`, `tcId` 52: msg, md. The self-test's own
/// vector, here checked through the public API.
pub const HASH256_TC52: ([u8; 16], [u8; 32]) = (
    [
        0x8f, 0x54, 0x3f, 0x18, 0x68, 0x3d, 0x3b, 0x2f, 0xd0, 0x72, 0x2b, 0xec, 0x60, 0x9c, 0xf3,
        0x2c,
    ],
    [
        0x4f, 0x43, 0xb1, 0x13, 0xef, 0x4f, 0xad, 0x75, 0x25, 0x4a, 0xf6, 0xfd, 0xb4, 0x35, 0xa5,
        0x87, 0x46, 0x2f, 0x98, 0xa4, 0xfc, 0x70, 0xa6, 0x64, 0xfa, 0x35, 0xb7, 0x94, 0x63, 0x6f,
        0x94, 0xce,
    ],
);

/// An Ascon-AEAD128 key, or why it was refused.
pub fn key() -> Result<AsconAEAD128Key, SymmetricCipherError> {
    let material =
        KeyMaterial::<16>::from_bytes_as_type(&[0x42; 16], KeyType::SymmetricCipherKey).unwrap();
    AsconAEAD128Key::from_key_material(&material)
}

/// A suspended Ascon-Hash256 state that `from_suspended` accepts, made without an Ascon-Hash256
/// hash: the version header, Ascon-Hash256's state tag (1) and an all-zero sponge.
pub fn suspended_hash256_state() -> [u8; SUSPENDED_ASCON_HASH256_STATE_LEN] {
    let mut state = [0u8; SUSPENDED_ASCON_HASH256_STATE_LEN];
    add_lib_ver(&mut state)[0] = 1;
    state
}

/// Every kind of Ascon hash and XOF is made, each way it can be, and computes.
pub fn make_every_ascon_hash_object() {
    let (msg, md) = HASH256_TC52;
    assert_eq!(AsconHash256::hash(&msg), md);
    let _ = AsconHash256::default().do_final();
    let _ = AsconXOF128::xof(b"", 16);
    let mut xof = AsconXOF128::new();
    xof.do_update(b"abc");
    let _ = xof.into_squeezer().do_output(8);
    let _ = AsconCXOF128::default().with_customization(b"z").unwrap().into_squeezer().do_output(8);
    let _ = AsconHash256::from_suspended(suspended_hash256_state()).unwrap().do_final();
    let _ = AsconHash256::from_suspended(AsconHash256::new().suspend()).unwrap().do_final();
    let _ = AsconXOF128::from_suspended(AsconXOF128::new().suspend()).unwrap().into_squeezer();
    let _ = AsconCXOF128::from_suspended(AsconCXOF128::new().suspend()).unwrap().into_squeezer();
}

/// An Ascon-AEAD128 key is made and encrypts and decrypts a message.
pub fn encrypt_and_decrypt_with_a_new_key() {
    let key = key().unwrap();
    let nonce = [7u8; 16];
    let mut buf = *b"attack at dawn";
    let (_, tag) = key.encrypt_detached_inplace_nonce(&nonce, b"ad", &mut buf).unwrap();
    key.decrypt_detached_inplace(&nonce, b"ad", &mut buf, &tag).unwrap();
    assert_eq!(&buf, b"attack at dawn");
}

/// Whether `f` panics.
pub fn panics<R>(f: impl FnOnce() -> R) -> bool {
    catch_unwind(AssertUnwindSafe(f)).is_err()
}

/// Every way of making or resuming an Ascon hash or XOF panics.
pub fn assert_every_ascon_hash_object_refused() {
    assert!(panics(AsconHash256::new));
    assert!(panics(AsconHash256::default));
    assert!(panics(|| AsconHash256::hash(b"")));
    assert!(panics(AsconXOF128::new));
    assert!(panics(|| AsconXOF128::xof(b"", 16)));
    assert!(panics(AsconCXOF128::new));
    assert!(panics(AsconCXOF128::default));
    assert!(panics(|| AsconHash256::from_suspended(suspended_hash256_state())));
}

/// Every Ascon-AEAD128 key is refused, with `status`.
pub fn assert_every_aead_key_refused(status: SelfTestStatus) {
    assert_eq!(key().err(), Some(SymmetricCipherError::SelfTestNotPassed(status)));
}
