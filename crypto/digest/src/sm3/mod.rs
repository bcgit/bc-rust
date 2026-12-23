//! Implements the SM3 cryptographic hash function as per GB/T 32905-2016 (also ISO/IEC 10118-3:2018
//! and IETF draft-sca-cfrg-sm3-02).
//!
//! SM3 is a 256-bit Merkle–Damgård hash with a 512-bit block, structurally similar to SHA-256 but
//! with different message expansion, round compression functions and constants.
//!
//! # Usage Examples
//! ## Hash
//! Hash functionality is accessed via the [`Hash`] trait, which is implemented by [`SM3`].
//!
//! The simplest usage is via the one-shot functions.
//! ```
//! use bouncycastle_core::traits::HashOneShot;
//! use bouncycastle_digest::sm3::SM3;
//!
//! let data: &[u8] = b"abc";
//! let output: Vec<u8> = SM3::hash(data);
//! ```
//!
//! It also has a streaming API that can accept input in chunks of any size.
//!
//! ```
//! use bouncycastle_core::traits::Hash;
//! use bouncycastle_digest::sm3::SM3;
//!
//! let data: &[u8] = b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x0C\x0D\x0E\x0F
//!                     \x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1A\x1B\x1C\x1D\x1E\x1F";
//! let mut sm3 = SM3::new();
//!
//! for chunk in data.chunks(16) {
//!     sm3.do_update(chunk);
//! }
//!
//! let output: Vec<u8> = sm3.do_final();
//! ```
//!
//! It is also possible to provide input where the final byte contains fewer than 8 bits of data
//! (a bit-oriented message, GB/T 32905-2016 s. 5.2). The partial byte is taken as it arrives in the
//! final octet of an ASN.1 BIT STRING: the message bits are its most significant bits, leading bit
//! first, and the low "unused" bits are ignored. The following hashes 16 bytes plus the 3 bits `101`:
//! ```
//! use bouncycastle_core::traits::Hash;
//! use bouncycastle_digest::sm3::SM3;
//!
//! let data: &[u8] = b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x0C\x0D\x0E\x0F\xA0";
//! let mut sm3 = SM3::new();
//! sm3.do_update(&data[..16]);
//! let output: Vec<u8> = sm3.do_final_partial_bits(data[16], 3).expect("num_partial_bits is in 0..=7");
//! ```
//!
//! HMAC and HKDF over SM3 are in [`crate::hmac`] and [`crate::hkdf`].
//!
//! # Memory Usage
//!
//! No heap memory is used by the algorithm itself; the `Vec<u8>`-returning convenience methods
//! allocate only the output buffer, and the `*_out` variants allocate nothing.
//!
//! | Object                     | Size (bytes) |
//! |----------------------------|--------------|
//! | `SM3`                      | 112          |
//! | Suspended state            | 108          |
//!
//! The object holds the 8-word chaining value plus one 64-byte block of buffered input.
//!
//! Per-call stack usage does not depend on the data length. Measured as the deepest frame chain
//! below each entry point in the release build (x86-64 Linux, rustc 1.97.0-nightly, return
//! addresses included; see `mem_usage_benches/src/bench_sm3_mem_usage.rs`):
//!
//! | Entry point                                     | Stack         |
//! |-------------------------------------------------|---------------|
//! | `SM3::do_update`                                | 848 B         |
//! | `SM3::do_final_out`                             | 880 B         |
//! | `SM3::do_final_partial_bits_out`                | 928 B         |
//! | `SM3::hash_out` (one-shot)                      | 1008 B        |
//! | `SM3::suspend` / `SM3::from_suspended`          | 8 / 40 B      |
//! | `HMACKey::<SM3>::from_key_material` / `mac_out` | 3120 / 1248 B |
//! | `HKDF_SM3::extract_and_expand_out`              | 4688 B        |
//!
//! # The `fips` feature
//!
//! SM3 has no FIPS 140-3 self-test, and is not an approved service. With the crate's
//! off-by-default `fips` cargo feature it passes the module-wide gate of such a service
//! (`integrity::module_gate`; that module's docs quote the requirement):
//!
//! * Nothing is made while the module is in the error state
//!   (`bouncycastle_core::fips::error_state()`), nor, in a program built with
//!   `--cfg bouncycastle_fips_integrity`, before the software integrity test has passed, which
//!   the first use runs. `new`, `Default` and the one-shots panic; `from_suspended` returns
//!   `SuspendableError::SelfTestNotPassed`.
//! * What was made before the module entered the error state panics at its next update, final
//!   or suspend, except that a partial-bit final returns `HashError::SelfTestNotPassed`.
//! * Without the `cfg` the gate is one atomic load and runs no self-test; without the feature
//!   it is not compiled.
//!
//! # 🚨 Security Considerations 🚨
//!
//! * SM3 offers 128 bits of collision resistance and 256 bits of preimage resistance.
//! * SM3 is a Merkle–Damgård construction and is therefore subject to length-extension:
//!   `H(k || m)` is not a secure MAC. Use HMAC ([`crate::hmac`]) for keyed hashing.
//! * The chaining value and input buffer are held in [`bouncycastle_utils::secret::Secret`] and
//!   zeroized on drop. The compression function runs in a frame of its own, and the stack it used,
//!   where the message schedule and working variables are spilled, is overwritten after it returns
//!   (in an optimised build; an unoptimised build's frames are larger than the overwrite).
//! * The implementation contains no data-dependent branches or table lookups.
//! * Message length: the specification permits messages shorter than 2^64 bits, so this
//!   implementation supports 2^61 - 1 bytes.
//!
//! # Suspending and resuming execution
//!
//! When hashing a large message, it can be advantageous to be able to suspend the operation
//! to a cache and resume it later; for example if waiting for the message to stream over a slow network
//! connection. For this reason, [`SM3`] impls [`Suspendable`].
//!
//! ```rust
//! use bouncycastle_digest::sm3::SM3;
//! use bouncycastle_core::traits::{Hash, Suspendable};
//!
//! let msg_part1 = b"The quick brown fox";
//! let msg_part2 = b" jumped over the lazy dog";
//!
//! let mut sm3 = SM3::new();
//! sm3.do_update(msg_part1);
//!
//! // suspend the in-progress hash while "waiting" for the second part of the message.
//! let serialized_state = sm3.suspend();
//!
//! // ... later, possibly on another host: resume from the serialized state.
//! let mut sm3_resumed = SM3::from_suspended(serialized_state).unwrap();
//! sm3_resumed.do_update(msg_part2);
//! let h: Vec<u8> = sm3_resumed.do_final();
//! ```

mod sm3;

pub use self::sm3::{SM3, SUSPENDED_SM3_STATE_LEN};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{Algorithm, AlgorithmOID, CollisionResistantHash, HashAlgParams};

/*** Imports needed for docs ***/
#[allow(unused_imports)]
use bouncycastle_core::traits::{Hash, Suspendable};

/// Algorithm name string for SM3, as used by the factories and CLI.
pub const SM3_NAME: &str = "SM3";

impl Algorithm for SM3 {
    const ALG_NAME: &'static str = SM3_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_128bit;
}

/// GB/T 32905-2016: 256-bit digest, 512-bit block.
impl HashAlgParams for SM3 {
    const OUTPUT_LEN: usize = 32;
    const BLOCK_LEN: usize = 64;
}

/// Assigned by the Chinese OSCCA: sm3 { 1 2 156 10197 1 401 }
impl AlgorithmOID for SM3 {
    const OID: &'static [u32] = &[1, 2, 156, 10197, 1, 401];
    const OID_DER: &'static [u8] = &[0x06, 0x08, 0x2A, 0x81, 0x1C, 0xCF, 0x55, 0x01, 0x83, 0x11];
}

impl CollisionResistantHash for SM3 {}
