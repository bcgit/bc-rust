//! Implements SHA-1 as per FIPS 180-4, for the protocols that still name it.
//!
//! SHA-1 is here so that existing data and peers can be interoperated with: a mask generation
//! function or a label hash an older RSA-OAEP peer chose, a fingerprint, a legacy key
//! identifier. It is not for new designs; see [Security Considerations](#-security-considerations-).
//!
//! # Usage Examples
//!
//! Hash functionality is accessed via the [`Hash`] trait, which is implemented by [`SHA1`].
//!
//! The simplest usage is via the one-shot functions.
//! ```
//! use bouncycastle_core::traits::HashOneShot;
//! use bouncycastle_digest::sha1::SHA1;
//!
//! let output: Vec<u8> = SHA1::hash(b"abc");
//! ```
//!
//! It also has a streaming API that can accept input in chunks of any size.
//!
//! ```
//! use bouncycastle_core::traits::Hash;
//! use bouncycastle_digest::sha1::SHA1;
//!
//! let data: &[u8] = b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x0C\x0D\x0E\x0F
//!                     \x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1A\x1B\x1C\x1D\x1E\x1F";
//! let mut sha1 = SHA1::new();
//!
//! for chunk in data.chunks(16) {
//!     sha1.do_update(chunk);
//! }
//!
//! let output: Vec<u8> = sha1.do_final();
//! ```
//!
//! A bit-oriented message (FIPS 180-4 s. 5.1) is finished with
//! [`do_final_partial_bits`](Hash::do_final_partial_bits), the trailing bits being the most
//! significant bits of the last byte, as in the SHA-2 module. A computation in progress can be
//! suspended and resumed through [`Suspendable`], also as there.
//!
//! # Memory Usage
//!
//! No heap memory is used by the algorithm itself; the `Vec<u8>`-returning convenience methods
//! allocate only the output buffer, and the `*_out` variants allocate nothing.
//!
//! | Object          | Size (bytes) |
//! |-----------------|--------------|
//! | `SHA1`          | 104          |
//! | Suspended state | 96           |
//!
//! The object holds the 5-word hash value plus one 64-byte block of buffered input.
//!
//! Per-call stack usage does not depend on the data length. The figures are the frames the
//! compiler reports for the release build (x86-64 Linux, rustc 1.97.0-nightly), summed down
//! each entry point's deepest call path with a return address per call. The deepest frame of
//! each is the 64-word stack wipe that follows the compression, 800 bytes with its return
//! address (see `mem_usage_benches/src/bench_sha1_mem_usage.rs`):
//!
//! | Entry point                              | Stack    |
//! |------------------------------------------|----------|
//! | `SHA1::do_update`                        | 848 B    |
//! | `SHA1::do_final_out`                     | 880 B    |
//! | `SHA1::do_final_partial_bits_out`        | 928 B    |
//! | `SHA1::hash_out` (one-shot)              | 1008 B   |
//! | `SHA1::suspend` / `SHA1::from_suspended` | 8 / 16 B |
//!
//! # 🚨 Security Considerations 🚨
//!
//! * **SHA-1 is not collision resistant.** Collisions have been published, and chosen-prefix
//!   collisions are practical, so it must not be used where an attacker gains from two messages
//!   with one digest: signatures, certificates, commitments, content addressing of untrusted
//!   data. Its [`MAX_SECURITY_STRENGTH`](Algorithm::MAX_SECURITY_STRENGTH) is
//!   [`SecurityStrength::None`] for that reason, and it does not carry
//!   [`CollisionResistantHash`](bouncycastle_core::traits::CollisionResistantHash), which the
//!   library's signing roles require: a signature over SHA-1 verifies and is not generated,
//!   unless the caller names the hash as
//!   [`WithoutCollisionResistance<SHA1>`](bouncycastle_core::hazmat::WithoutCollisionResistance).
//! * Uses that do not rest on collision resistance, such as MGF1 and the label hash of RSA-OAEP,
//!   are not broken by the collision attacks, but offer no reason to choose SHA-1 over SHA-2
//!   where the choice is open.
//! * SHA-1 is a Merkle-Damgard construction and is subject to length extension: `H(k || m)` is
//!   not a MAC.
//! * The hash value and input buffer are held in [`bouncycastle_utils::secret::Secret`] and
//!   zeroized on drop. The compression function runs in a frame of its own, and the stack it used,
//!   where the message schedule and working variables are spilled, is overwritten after it returns
//!   (in an optimised build; an unoptimised build's frames are larger than the overwrite).
//! * The implementation contains no data-dependent branches or table lookups.
//! * Message length: FIPS 180-4 permits messages shorter than 2^64 bits, so this implementation
//!   supports 2^61 - 1 bytes.
//!
//! # The `fips` feature
//!
//! With the crate's off-by-default `fips` cargo feature, SHA-1 carries its FIPS 140-3 power-on
//! self-test (CAST), `self_test()`, and `self_test_status()`. This is a self-test, not a validated
//! module; the `bouncycastle-fips` crate documents the requirements, and `self_test()` names the
//! CAVP vector it embeds.
//!
//! * No SHA-1 hash can be created until the self-test has passed. If it has not run, the first
//!   hash created (by `new`, `Default`, a one-shot, `from_suspended`, or an HMAC or other
//!   construction over it) runs it; others created meanwhile wait for that run. `from_suspended`
//!   returns a refusal as `SuspendableError::SelfTestNotPassed` with the status; the other
//!   constructors return no `Result`, so there a refusal is a panic.
//! * A failure of any self-test, SHA-1's or another algorithm's, puts the module in the error
//!   state (`bouncycastle_core::fips::error_state()`) for the rest of the process: creating a
//!   hash panics, and a hash that already exists panics on its next update, final or suspend,
//!   except that a partial-bit final (`do_final_partial_bits` and its `_out` form) returns
//!   `HashError::SelfTestNotPassed`.
//! * In a program built with `--cfg bouncycastle_fips_integrity`, no SHA-1 hash is created
//!   until the software integrity test has passed either (`crate::integrity`): the gate asks
//!   it after the SHA-1 self-test, which itself needs nothing of that test.
//! * SHA-1 is still a non-approved service of the module: `bouncycastle_fips::approved` does not
//!   offer it. FIPS 140-3 IG 10.3.A Resolution 2 asks for its CAST and GeneralNote8 allows one
//!   ahead of a non-approved use; both are quoted in the `bouncycastle-fips` crate docs.
//! * An application normally enables it through `bouncycastle-fips`. It may leave the self-test
//!   to the first use of SHA-1, or run every self-test up front with
//!   `bouncycastle_fips::power_on_self_tests()` first thing in `main`.

#[cfg(feature = "fips")]
mod self_test;
mod sha1;

#[cfg(feature = "fips")]
pub(crate) use self::self_test::passed as self_test_passed;
#[cfg(feature = "fips")]
pub use self::self_test::{self_test, self_test_status};
pub use self::sha1::{SHA1, SUSPENDED_SHA1_STATE_LEN};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{Algorithm, AlgorithmOID, HashAlgParams};

/*** Imports needed for docs ***/
#[allow(unused_imports)]
use bouncycastle_core::traits::{Hash, Suspendable};

/// Algorithm name string for SHA-1, as used by the CLI.
pub const SHA1_NAME: &str = "SHA1";

/// SHA-1 is credited with no security strength: see the module's Security Considerations.
impl Algorithm for SHA1 {
    const ALG_NAME: &'static str = SHA1_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::None;
}

/// FIPS 180-4 Figure 1: 160-bit digest, 512-bit block.
impl HashAlgParams for SHA1 {
    const OUTPUT_LEN: usize = 20;
    const BLOCK_LEN: usize = 64;
}

/// RFC 8017 Appendix B.1: id-sha1 { iso(1) identified-organization(3) oiw(14) secsig(3)
/// algorithms(2) 26 }
impl AlgorithmOID for SHA1 {
    const OID: &'static [u32] = &[1, 3, 14, 3, 2, 26];
    const OID_DER: &'static [u8] = &[0x06, 0x05, 0x2B, 0x0E, 0x03, 0x02, 0x1A];
}
