//! Implements the BLAKE3 cryptographic hash function -- the `hash`, `keyed_hash` and `derive_key`
//! modes, with extendable output -- as per the BLAKE3 specification (J. O'Connor, J.-P. Aumasson,
//! S. Neves, Z. Wilcox-O'Hearn, "BLAKE3: one function, fast everywhere", version 20211102173700).
//!
//! * [`BLAKE3`]: the `hash` mode, as a [`Hash`] and a [`XOF`].
//! * [`BLAKE3DeriveKey`]: the `derive_key` mode, as a [`Hash`] and a [`XOF`], and over
//!   key material with [`BLAKE3DeriveKey::derive_key_out`].
//! * [`BLAKE3KeyedHashKey`]: the `keyed_hash` key, which hands out [`BLAKE3KeyedHash`] workers, a
//!   MAC with extended keyed output via [`BLAKE3KeyedHash::into_squeezer`].
//!
//! # Usage Examples
//! ```
//! use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
//! use bouncycastle_core::traits::XOFOneShot;
//! use bouncycastle_core::traits::{Hash, HashOneShot, XOF, XOFSqueezer};
//! use bouncycastle_digest::blake3::{BLAKE3, BLAKE3DeriveKey};
//!
//! // One-shot: the official test vector for the empty input begins af1349b9.
//! assert_eq!(BLAKE3::hash(b"")[..4], [0xaf, 0x13, 0x49, 0xb9]);
//!
//! // Streaming, then reading any amount of output; the first 32 bytes are the hash.
//! let mut blake3 = BLAKE3::new();
//! blake3.do_update(b"ab");
//! blake3.do_update(b"c");
//! let mut squeezer = blake3.into_squeezer();
//! let long = [squeezer.do_output(40), squeezer.do_output(60)].concat();
//! assert_eq!(long, BLAKE3::xof(b"abc", 100));
//! assert_eq!(long[..32], BLAKE3::hash(b"abc"));
//!
//! // derive_key: a hardcoded context string, then the key material, typed at both ends.
//! const CONTEXT: &[u8] = b"example.com 2019-12-25 16:18:03 session tokens v1";
//! let ikm = KeyMaterial::<32>::from_bytes_as_type(&[0x0bu8; 32], KeyType::CryptographicRandom)?;
//! let mut derived = KeyMaterial::<64>::new();
//! BLAKE3DeriveKey::new(CONTEXT).derive_key_out(&ikm, 64, &mut derived)?;
//! assert_eq!(derived.key_type(), KeyType::CryptographicRandom);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! The `keyed_hash` mode takes a 32-byte key tagged [`KeyType::MACKey`]:
//! ```
//! use bouncycastle_core::key_material::{KeyMaterial256, KeyType};
//! use bouncycastle_core::symmetric_key::{
//!     FromAnyKeyMaterial, MACGenerationKey, MACVerificationKey,
//! };
//! use bouncycastle_core::traits::{MACGenerator, XOFSqueezer};
//! use bouncycastle_digest::blake3::BLAKE3KeyedHashKey;
//!
//! let material = KeyMaterial256::from_bytes_as_type(&[0x42u8; 32], KeyType::MACKey).unwrap();
//! let key = BLAKE3KeyedHashKey::from_key_material(&material).unwrap();
//!
//! let tag: [u8; 32] = key.mac(b"message");
//! assert!(key.verify(b"message", &tag).is_ok()); // constant-time comparison
//!
//! // Streaming, then extended keyed output: its first 32 bytes are the tag.
//! let mut mac = key.create_generator();
//! mac.do_update(b"mess");
//! mac.do_update(b"age");
//! assert_eq!(mac.into_squeezer().do_output(64)[..32], tag);
//! ```
//!
//! # Memory Usage
//!
//! No heap memory is used except by the `Vec`-returning convenience methods.
//!
//! | Object                                    | Size (bytes) |
//! |-------------------------------------------|--------------|
//! | [`BLAKE3`], [`BLAKE3DeriveKey`]           | 1880         |
//! | [`BLAKE3KeyedHashKey`]                    | 36           |
//! | [`BLAKE3KeyedHash`]                       | 1856         |
//! | [`BLAKE3Squeezer`]                        | 192          |
//! | [`BLAKE3KeyedSqueezer`], [`BLAKE3DeriveKeySqueezer`] | 192 |
//! | [`SUSPENDED_BLAKE3_STATE_LEN`]            | 1874         |
//! | [`SUSPENDED_BLAKE3_SQUEEZER_STATE_LEN`]   | 116          |
//!
//! 1728 bytes of a hasher are the chaining-value stack, sized for the full 2^64-byte input range
//! (spec s. 5.4).
//!
//! Peak stack per call, measured by painting the stack below a non-inlined call into the operation
//! (the object and the output buffer included, the 4 KiB input static, and the stack wipe after
//! compressing, 1 KiB or 512 bytes; release build with thin LTO, x86_64, rustc 1.97.0-nightly):
//!
//! | Operation                                              | Stack   |
//! |--------------------------------------------------------|---------|
//! | [`BLAKE3`] hash, one-shot or streaming                 | 5176 B  |
//! | [`BLAKE3`] XOF, 512 bytes of output                    | 6040 B  |
//! | [`BLAKE3`] `suspend`, `from_suspended`, finish         | 11432 B |
//! | [`BLAKE3Squeezer`] `suspend`, `from_suspended`, output | 5944 B  |
//! | [`BLAKE3KeyedHashKey`] from key material               | 456 B   |
//! | [`BLAKE3KeyedHashKey`] `mac_out`                       | 3320 B  |
//! | [`BLAKE3KeyedHash`] `into_squeezer`, 512 bytes         | 6072 B  |
//! | [`BLAKE3DeriveKey`] `new`, `hash_out`                  | 6280 B  |
//!
//! # The `fips` feature
//!
//! BLAKE3 has no FIPS 140-3 self-test, and is not an approved service. With the crate's
//! off-by-default `fips` cargo feature it passes the module-wide gate of such a service
//! (`integrity::module_gate`; that module's docs quote the requirement):
//!
//! * Nothing is made while the module is in the error state
//!   (`bouncycastle_core::fips::error_state()`), nor, in a program built with
//!   `--cfg bouncycastle_fips_integrity`, before the software integrity test has passed, which
//!   the first use runs. `BLAKE3::new`, `Default`, the one-shots and `BLAKE3DeriveKey::new` panic;
//!   `from_suspended` of the hash and of its squeezer returns
//!   `SuspendableError::SelfTestNotPassed`, and the keyed-hash key constructors
//!   `MACError::SelfTestNotPassed`.
//! * What was made before the module entered the error state panics at its next update, final
//!   or suspend, except that a partial-bit final and `into_squeezer_partial_bits` return
//!   `HashError::SelfTestNotPassed`.
//!   A squeezer panics at its next read, a keyed-hash key makes no worker (`create_generator`,
//!   `create_verifier` and the one-shots over them panic), and
//!   `BLAKE3DeriveKey::derive_key_out` returns `KDFError::SelfTestNotPassed`.
//! * Without the `cfg` the gate is one atomic load and runs no self-test; without the feature
//!   it is not compiled.
//!
//! # 🚨 Security Considerations 🚨
//!
//! * Every type here reports [`SecurityStrength::_128bit`] (see the [`Algorithm`] impls); the
//!   256-bit key and longer outputs do not raise it.
//! * Shorter outputs are prefixes of longer ones (s. 2.6): the output length is not bound into the
//!   result.
//! * `keyed_hash` is a MAC and PRF by design (s. 6.1); its key must be 32 uniformly random bytes.
//!   [`BLAKE3KeyedHash::into_squeezer`] has no output-length floor.
//! * The `derive_key` context string must be hardcoded, globally unique and application-specific,
//!   never variable data (s. 6.2); see [`BLAKE3DeriveKey`].
//! * BLAKE3 is byte-oriented: a partial final byte is refused.
//! * State and buffers are zeroized on drop, and each operation that compresses (an update that
//!   fills a block, a final, a squeezer read) runs in a frame of its own whose stack is overwritten
//!   afterwards, sized for an optimised build. There are no data-dependent branches or table
//!   lookups.
//! * The `keyed_hash` and `derive_key` workers are not suspendable: their states hold key
//!   material.
//! * `into_squeezer` moves the hasher, and a move wipes nothing: a copy of its chaining values
//!   may stay on the stack. One that has absorbed a secret, or is keyed, is finished with
//!   `finish_squeezer` instead ([`BLAKE3KeyedHash::finish_squeezer`]), which leaves it where it
//!   sits, to be dropped.
//!
//! # Suspending and resuming execution
//!
//! [`BLAKE3`] and [`BLAKE3Squeezer`] implement [`Suspendable`]. [`BLAKE3KeyedHash`],
//! [`BLAKE3KeyedSqueezer`], [`BLAKE3DeriveKey`] and [`BLAKE3DeriveKeySqueezer`] cannot be
//! suspended, because their states contain key material; a message in progress is paused by
//! holding the worker.
//! ```
//! use bouncycastle_core::traits::{Hash, HashOneShot, Suspendable};
//! use bouncycastle_digest::blake3::BLAKE3;
//!
//! let mut blake3 = BLAKE3::new();
//! blake3.do_update(b"part one, ");
//! let mut resumed = BLAKE3::from_suspended(blake3.suspend()).unwrap();
//! resumed.do_update(b"part two");
//! assert_eq!(resumed.do_final(), BLAKE3::hash(b"part one, part two"));
//! ```

mod blake3;
mod compress;

pub use self::blake3::{
    BLAKE3, BLAKE3DeriveKey, BLAKE3DeriveKeySqueezer, BLAKE3KeyedHash, BLAKE3KeyedHashKey,
    BLAKE3KeyedSqueezer, BLAKE3Squeezer, SUSPENDED_BLAKE3_SQUEEZER_STATE_LEN,
    SUSPENDED_BLAKE3_STATE_LEN,
};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{Algorithm, CollisionResistantHash, HashAlgParams};

/*** Imports needed for docs ***/
#[allow(unused_imports)]
use bouncycastle_core::key_material::KeyType;
#[allow(unused_imports)]
use bouncycastle_core::traits::{Hash, MACGenerator, Suspendable, XOF};

/// Algorithm name string for BLAKE3 (`hash` mode), as used by the factories and CLI.
pub const BLAKE3_NAME: &str = "BLAKE3";

/// Algorithm name string for BLAKE3 in `derive_key` mode.
pub const BLAKE3_DERIVE_KEY_NAME: &str = "BLAKE3-DeriveKey";

/// Algorithm name string for BLAKE3 in `keyed_hash` mode, as used by the factories and CLI.
pub const BLAKE3_KEYED_HASH_NAME: &str = "BLAKE3-KeyedHash";

/// BLAKE3 spec s. 4.1: "BLAKE3 targets 128-bit security for all of its security goals."
impl Algorithm for BLAKE3 {
    const ALG_NAME: &'static str = BLAKE3_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_128bit;
}

/// As for [`BLAKE3`]: the 256-bit key is "an extra defense layer" (s. 4.1), not a higher target.
impl<Dir> Algorithm for BLAKE3KeyedHash<'_, Dir> {
    const ALG_NAME: &'static str = BLAKE3_KEYED_HASH_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_128bit;
}

/// As for [`BLAKE3`].
impl Algorithm for BLAKE3DeriveKey {
    const ALG_NAME: &'static str = BLAKE3_DERIVE_KEY_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_128bit;
}

/// BLAKE3 spec s. 2.1: the default output is 32 bytes ("The chaining value of the root node,
/// encoded as 32 bytes ... is the default-length BLAKE3 hash"); s. 2.2: 64-byte message blocks.
/// BLAKE3 has no assigned OID.
impl HashAlgParams for BLAKE3 {
    const OUTPUT_LEN: usize = 32;
    const BLOCK_LEN: usize = 64;
}

/// The default-length hash; [`BLAKE3DeriveKey`], whose function depends on its context, does not
/// carry the marker.
impl CollisionResistantHash for BLAKE3 {}
