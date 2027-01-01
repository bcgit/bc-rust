//! BLAKE2b-512 and BLAKE2s-256 (RFC 7693, "The BLAKE2 Cryptographic Hash and Message
//! Authentication Code (MAC)"), unkeyed and in BLAKE2's built-in keyed mode.
//!
//! | Type                | RFC 7693 parameters           | Use                                  |
//! |---------------------|-------------------------------|--------------------------------------|
//! | [`BLAKE2b_512`]     | BLAKE2b, nn = 64, kk = 0      | [`Hash`]                             |
//! | [`BLAKE2s_256`]     | BLAKE2s, nn = 32, kk = 0      | [`Hash`]                             |
//! | [`BLAKE2b_512_MACKey`] | BLAKE2b, nn = 64, kk = 1..=64 | MAC key; worker [`BLAKE2b_512_MAC`] |
//! | [`BLAKE2s_256_MACKey`] | BLAKE2s, nn = 32, kk = 1..=32 | MAC key; worker [`BLAKE2s_256_MAC`] |
//!
//! Other digest lengths, salt and personalisation, and the tree / parallel / XOF variants are not
//! implemented.
//!
//! # Usage Examples
//! ```
//! use bouncycastle_core::traits::{Hash, HashOneShot};
//! use bouncycastle_digest::blake2::{BLAKE2b_512, BLAKE2s_256};
//!
//! // RFC 7693 Appendix A and B.
//! assert_eq!(BLAKE2b_512::hash(b"abc")[..4], [0xBA, 0x80, 0xA5, 0x3F]);
//!
//! let mut blake2s = BLAKE2s_256::new();
//! blake2s.do_update(b"a");
//! blake2s.do_update(b"bc");
//! assert_eq!(blake2s.do_final()[..4], [0x50, 0x8C, 0x5E, 0x8C]);
//! ```
//!
//! A MAC is reached through its key object, built from [`KeyMaterial`] tagged
//! [`KeyType::MACKey`]:
//! ```
//! use bouncycastle_core::key_material::{KeyMaterial256, KeyType};
//! use bouncycastle_core::symmetric_key::FromAnyKeyMaterial;
//! use bouncycastle_core::symmetric_key::{MACGenerationKey, MACVerificationKey};
//! use bouncycastle_core::traits::MACVerifier;
//! use bouncycastle_digest::blake2::BLAKE2s_256_MACKey;
//!
//! let material = KeyMaterial256::from_bytes_as_type(&[0x0Bu8; 32], KeyType::MACKey).unwrap();
//! let key = BLAKE2s_256_MACKey::from_key_material(&material).unwrap();
//!
//! let tag: [u8; 32] = key.mac(b"message");
//! assert!(key.verify(b"message", &tag).is_ok());
//!
//! let mut mac = key.create_verifier();
//! mac.do_update(b"mess");
//! mac.do_update(b"age");
//! assert!(mac.do_verify_final(&tag).is_ok());
//! ```
//!
//! # Memory Usage
//!
//! No heap memory is used by the algorithm itself. Sizes from `core::mem::size_of` on x86_64:
//!
//! | Object                                                  | Size (bytes) |
//! |---------------------------------------------------------|--------------|
//! | [`BLAKE2b_512`], [`BLAKE2b_512_MAC`]                    | 224          |
//! | [`BLAKE2s_256`], [`BLAKE2s_256_MAC`]                    | 112          |
//! | [`BLAKE2b_512_MACKey`]                                  | 240          |
//! | [`BLAKE2s_256_MACKey`]                                  | 120          |
//! | BLAKE2b-512 suspended state                             | 212          |
//! | BLAKE2s-256 suspended state                             | 108          |
//!
//! Peak stack per call, measured by painting the stack, calling the operation through a function
//! pointer and finding the deepest byte it changed below the caller's stack pointer, with two
//! paint values in turn, rounded up to an 8-byte word (the return address, the object and the
//! output buffer included, the 1 KiB input static, streaming in 100-byte updates, `mac_out` after
//! building its key; release build with thin LTO, x86_64, rustc 1.97.0-nightly):
//!
//! | Operation                                   | BLAKE2b-512 | BLAKE2s-256 |
//! |---------------------------------------------|-------------|-------------|
//! | hash, one-shot / streaming                  | 696 / 952 B | 424 / 568 B |
//! | MAC key from [`KeyMaterial`]                | 840 B       | 472 B       |
//! | MAC, the key's `mac_out`                    | 1032 B      | 600 B       |
//! | hash `suspend`, `from_suspended`, finish    | 1608 B      | 808 B       |
//!
//! # The `fips` feature
//!
//! BLAKE2 has no FIPS 140-3 self-test, and is not an approved service. With the crate's
//! off-by-default `fips` cargo feature it passes the module-wide gate of such a service
//! (`integrity::module_gate`; that module's docs quote the requirement):
//!
//! * Nothing is made while the module is in the error state
//!   (`bouncycastle_core::fips::error_state()`), nor, in a program built with
//!   `--cfg bouncycastle_fips_integrity`, before the software integrity test has passed, which
//!   the first use runs. `new`, `Default` and the one-shots panic; `from_suspended` returns
//!   `SuspendableError::SelfTestNotPassed`, and the MAC key constructors
//!   `MACError::SelfTestNotPassed`.
//! * What was made before the module entered the error state panics at its next update, final
//!   or suspend, except that a partial-bit final returns `HashError::SelfTestNotPassed`.
//!   A MAC key that exists makes no worker: `create_generator`, `create_verifier` and the
//!   one-shots over them panic.
//! * Without the `cfg` the gate is one atomic load and runs no self-test; without the feature
//!   it is not compiled.
//!
//! # 🚨 Security Considerations 🚨
//!
//! * BLAKE2b-512 offers 256 bits and BLAKE2s-256 128 bits of collision resistance (RFC 7693 s. 4).
//! * Use the MAC keys for keyed hashing: BLAKE2 "has a built-in keying mechanism" (RFC 7693
//!   s. 1). Because the last block is compressed with the finalization flag set, the keyed mode
//!   is not open to length extension the way a Merkle-Damgard hash of key || message is. A MAC
//!   key should be uniformly random.
//! * A truncated output is the full digest cut short, not BLAKE2 with a smaller `nn`, which is a
//!   different function.
//! * Verify tags with `verify` / [`MACVerifier::do_verify_final`], which compare in constant time.
//! * BLAKE2 is byte-oriented: [`Hash::do_final_partial_bits`] refuses 1 to 7 partial bits.
//! * State and buffered input, including the key block, are zeroized on drop; the compression
//!   function's stack locals are not. There are no data-dependent branches or table lookups.
//!
//! # Suspending and resuming execution
//!
//! The hash types impl [`Suspendable`]. The MAC workers do not suspend: a keyed state is key-derived
//! material, and a message in progress is paused by holding its worker.
//!
//! ```rust
//! use bouncycastle_digest::blake2::BLAKE2b_512;
//! use bouncycastle_core::traits::{Hash, Suspendable};
//!
//! let mut blake2b = BLAKE2b_512::new();
//! blake2b.do_update(b"The quick brown fox");
//! let serialized_state = blake2b.suspend();
//!
//! // ... later, possibly on another host.
//! let mut resumed = BLAKE2b_512::from_suspended(serialized_state).unwrap();
//! resumed.do_update(b" jumps over the lazy dog");
//! let h: Vec<u8> = resumed.do_final();
//! ```

mod blake2b;
mod blake2s;

pub(crate) use self::blake2b::Blake2bCore;
pub use self::blake2b::{
    BLAKE2b_512, BLAKE2b_512_MAC, BLAKE2b_512_MACKey, SUSPENDED_BLAKE2B_512_STATE_LEN,
};
pub use self::blake2s::{
    BLAKE2s_256, BLAKE2s_256_MAC, BLAKE2s_256_MACKey, SUSPENDED_BLAKE2S_256_STATE_LEN,
};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{Algorithm, AlgorithmOID, CollisionResistantHash, HashAlgParams};

/*** Imports needed for docs ***/
#[allow(unused_imports)]
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
#[allow(unused_imports)]
use bouncycastle_core::traits::{Hash, MACVerifier, Suspendable};

/// Algorithm name string for BLAKE2b-512, as used by the factories and CLI.
pub const BLAKE2B_512_NAME: &str = "BLAKE2b-512";
/// Algorithm name string for BLAKE2s-256, as used by the factories and CLI.
pub const BLAKE2S_256_NAME: &str = "BLAKE2s-256";
/// Algorithm name string for keyed BLAKE2b-512, as used by the factories and CLI.
pub const BLAKE2B_512_MAC_NAME: &str = "BLAKE2b-512-MAC";
/// Algorithm name string for keyed BLAKE2s-256, as used by the factories and CLI.
pub const BLAKE2S_256_MAC_NAME: &str = "BLAKE2s-256-MAC";

/// RFC 7693 s. 4: id-blake2b512 has "Collision Security 2**256".
impl Algorithm for BLAKE2b_512 {
    const ALG_NAME: &'static str = BLAKE2B_512_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_256bit;
}

/// RFC 7693 s. 4: id-blake2s256 has "Collision Security 2**128".
impl Algorithm for BLAKE2s_256 {
    const ALG_NAME: &'static str = BLAKE2S_256_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_128bit;
}

/// Keyed BLAKE2b-512: the same strength as the hash.
impl<Dir> Algorithm for BLAKE2b_512_MAC<'_, Dir> {
    const ALG_NAME: &'static str = BLAKE2B_512_MAC_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_256bit;
}

/// Keyed BLAKE2s-256: the same strength as the hash.
impl<Dir> Algorithm for BLAKE2s_256_MAC<'_, Dir> {
    const ALG_NAME: &'static str = BLAKE2S_256_MAC_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_128bit;
}

/// RFC 7693 s. 2.1: nn = 64 output bytes, bb = 128 block bytes.
impl HashAlgParams for BLAKE2b_512 {
    const OUTPUT_LEN: usize = 64;
    const BLOCK_LEN: usize = 128;
}

/// RFC 7693 s. 2.1: nn = 32 output bytes, bb = 64 block bytes.
impl HashAlgParams for BLAKE2s_256 {
    const OUTPUT_LEN: usize = 32;
    const BLOCK_LEN: usize = 64;
}

impl CollisionResistantHash for BLAKE2b_512 {}
impl CollisionResistantHash for BLAKE2s_256 {}

/// RFC 7693 s. 4: id-blake2b512 OBJECT IDENTIFIER ::= { blake2b 16 }, under
/// hashAlgs = 1.3.6.1.4.1.1722.12.2 and blake2b = { hashAlgs 1 }.
impl AlgorithmOID for BLAKE2b_512 {
    const OID: &'static [u32] = &[1, 3, 6, 1, 4, 1, 1722, 12, 2, 1, 16];
    const OID_DER: &'static [u8] =
        &[0x06, 0x0B, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x8D, 0x3A, 0x0C, 0x02, 0x01, 0x10];
}

/// RFC 7693 s. 4: id-blake2s256 OBJECT IDENTIFIER ::= { blake2s 8 }, under
/// hashAlgs = 1.3.6.1.4.1.1722.12.2 and blake2s = { hashAlgs 2 }.
impl AlgorithmOID for BLAKE2s_256 {
    const OID: &'static [u32] = &[1, 3, 6, 1, 4, 1, 1722, 12, 2, 2, 8];
    const OID_DER: &'static [u8] =
        &[0x06, 0x0B, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x8D, 0x3A, 0x0C, 0x02, 0x02, 0x08];
}

/// RFC 7693 s. 4: "The same OID can be used for both keyed and unkeyed hashing since in the latter
/// case the key simply has zero length." So keyed BLAKE2b-512 shares id-blake2b512.
impl<Dir> AlgorithmOID for BLAKE2b_512_MAC<'_, Dir> {
    const OID: &'static [u32] = BLAKE2b_512::OID;
    const OID_DER: &'static [u8] = BLAKE2b_512::OID_DER;
}

/// RFC 7693 s. 4, as for [`BLAKE2b_512_MAC`]: keyed BLAKE2s-256 shares id-blake2s256.
impl<Dir> AlgorithmOID for BLAKE2s_256_MAC<'_, Dir> {
    const OID: &'static [u32] = BLAKE2s_256::OID;
    const OID_DER: &'static [u8] = BLAKE2s_256::OID_DER;
}
