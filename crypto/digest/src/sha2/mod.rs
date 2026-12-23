//! Implements SHA2 as per NIST FIPS 180-4.
//!
//! This module provides the following primitives:
//!
//! * SHA2 [`Hash`] functions.
//!
//! HMAC and HKDF over these hashes are in [`crate::hmac`] and [`crate::hkdf`].
//!
//! # Usage Examples
//! ## Hash
//! Hash functionality is accessed via the [`bouncycastle_core::traits::Hash`] trait,
//! which is implemented by all the SHA2 primitives.
//!
//! The simplest usage is via the static functions.
//! ```
//! use bouncycastle_core::traits::HashOneShot;
//! use bouncycastle_digest::sha2;
//!
//! let data: &[u8] = b"Hello, world!";
//! let output: Vec<u8> = sha2::SHA256::hash(data);
//! ```
//!
//! More advanced usage will require creating a SHA2 object to hold state between successive calls,
//! for example, if input is received in chunks and not all available at the same time:
//!
//! ```
//! use bouncycastle_digest::sha2;
//! use bouncycastle_core::traits::Hash;
//!
//! let data: &[u8] = b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x0C\x0D\x0E\x0F
//!                     \x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1A\x1B\x1C\x1D\x1E\x1F
//!                     \x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x0C\x0D\x0E\x0F
//!                     \x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1A\x1B\x1C\x1D\x1E\x1F";
//! let mut sha2 = sha2::SHA256::new();
//!
//! for chunk in data.chunks(16) {
//!     sha2.do_update(chunk);
//! }
//!
//! let output: Vec<u8> = sha2.do_final();
//! ```
//!
//! ## Partial byte
//! It is also possible to provide input where the final byte contains fewer than 8 bits of data
//! (a bit-oriented message, FIPS 180-4 s. 5.1). The partial byte is taken as the most significant bits,
//! leading bit first, and the low "unused" bits are ignored. The following hashes 16 bytes plus the
//! 3 message bits `101`:
//! ```
//! use bouncycastle_core::traits::Hash;
//! use bouncycastle_digest::sha2;
//!
//! let data: &[u8] = b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x0C\x0D\x0E\x0F\xA0";
//! let mut sha2 = sha2::SHA256::new();
//! sha2.do_update(&data[..16]);
//! let output: Vec<u8> = sha2.do_final_partial_bits(data[16], 3).expect("num_partial_bits is in 0..=7");
//! ```
//! # SHA512t
//!
//! See [`SHA512t`] for documentation around defining a custom truncation length of SHA512 other
//! than the [`SHA512_224`] and [`SHA512_256`] defined in FIPS 180-4.
//!
//! # Cloning mid-stream
//!
//! The hash types here are [`Clone`], so one that has absorbed a common prefix can be forked and
//! each copy finished over its own suffix:
//!
//! ```
//! use bouncycastle_core::traits::{Hash, HashOneShot};
//! use bouncycastle_digest::sha2;
//!
//! let mut hasher = sha2::SHA256::new();
//! hasher.do_update(b"a common prefix, ");
//! let mut fork = hasher.clone();
//!
//! hasher.do_update(b"one suffix");
//! fork.do_update(b"another suffix");
//!
//! let first: Vec<u8> = hasher.do_final();
//! let second: Vec<u8> = fork.do_final();
//! assert_eq!(first, sha2::SHA256::hash(b"a common prefix, one suffix"));
//! assert_eq!(second, sha2::SHA256::hash(b"a common prefix, another suffix"));
//! ```
//!
//! # Suspending and resuming execution
//!
//! When hashing a large message, it can be advantageous to be able to suspend the operation
//! to a cache and resume it later; for example if waiting for the message to stream over a slow network
//! connection.
//!
//! For this reason, all SHA2 algorithms impl [`Suspendable`].
//!
//! ```rust
//! use bouncycastle_digest::sha2;
//! use bouncycastle_core::traits::{Hash, Suspendable};
//!
//! let msg_part1 = b"The quick brown fox";
//! let msg_part2 = b" jumped over the lazy dog";
//!
//! let mut sha2 = sha2::SHA256::new();
//! sha2.do_update(msg_part1);
//!
//! // suspend the in-progress extract while "waiting" for the second part of the message.
//! let serialized_state = sha2.suspend();
//!
//! // ...
//! // do other things in the meantime
//! // ...
//!
//! // ... later, possibly on another host: resume from the serialized state.
//! let mut sha2_resumed = sha2::SHA256::from_suspended(serialized_state).unwrap();
//! sha2_resumed.do_update(msg_part2);
//! let h: Vec<u8> = sha2_resumed.do_final();
//! ```
//!
//! # Memory Usage
//!
//! | Object                                          | Size (bytes) |
//! |-------------------------------------------------|--------------|
//! | `SHA224`, `SHA256`                              | 112          |
//! | `SHA384`, `SHA512`, `SHA512t<T>`                 | 208          |
//! | Suspended `SHA224`/`SHA256` state               | 108          |
//! | Suspended `SHA384`/`SHA512`/`SHA512t<T>` state  | 204          |
//!
//! `T` does not affect either size: the truncation happens on the way out of `do_final`, so every
//! member of the SHA-512 family carries the same 512-bit chaining value and 1024-bit buffer.
//!
//! # 🚨 Security Considerations 🚨
//!
//! * SHA-224/256/384/512 offer 112/128/192/256 bits of collision resistance respectively;
//!   SHA-512/224 and SHA-512/256 offer 112 and 128 bits (SP 800-107r1, Table 1 (§4.2)). More
//!   generally SHA-512/t offers t/2 bits, which is what [`SHA512t`]'s `MAX_SECURITY_STRENGTH`
//!   reports, rounded down to a modelled level.
//! * **A short SHA-512/t truncation is a weak hash.** [`SHA512t`] accepts any `T` FIPS 180-4
//!   s. 5.3.6 defines a hash for, and the smaller `T` is, the less collision resistance it
//!   offers: SHA-512/8 has a one-byte digest, and every `T` below 224 reports
//!   `SecurityStrength::None`. Pick `T` for the security level you need, not for the digest size
//!   you would like.
//! * SHA-2 is a Merkle–Damgård construction and is therefore subject to length-extension:
//!   `H(k || m)` is not a secure MAC. Use HMAC ([`crate::hmac`]) for keyed hashing.
//! * SHA-224, SHA-384, SHA-512/224 and SHA-512/256 are truncations of SHA-256 or SHA-512 with
//!   distinct initial values, and are not vulnerable to length extension in the same direct way, but
//!   should still not be used as `H(k || m)` MACs.
//! * The chaining value and input buffer are held in [`bouncycastle_utils::secret::Secret`] and
//!   zeroized on drop. The compression function runs in a frame of its own, and the stack it used,
//!   where the message schedule and working variables are spilled, is overwritten after it returns
//!   (in an optimised build; an unoptimised build's frames are larger than the overwrite).
//! * The implementation contains no data-dependent branches or table lookups.
//! * Message length: FIPS 180-4 permits 2^64 bits for SHA-224/256 and 2^128 bits for SHA-384/512
//!   and SHA-512/t. This implementation supports 2^61 - 1 bytes for SHA-224/256 (the standard's
//!   limit) and 2^64 - 1 bytes (2^67 bits) for the SHA-512 family, its byte counter's range.
//!
//! # The `fips` feature
//!
//! With the crate's off-by-default `fips` cargo feature, SHA-2 carries two FIPS 140-3 power-on
//! self-tests (CASTs): `sha256_self_test()`, which covers SHA-224 and SHA-256, and
//! `sha512_self_test()`, which covers SHA-384, SHA-512 and SHA-512/t; each has a
//! `*_self_test_status()`. This is a self-test, not a validated module; the `bouncycastle-fips`
//! crate documents the requirements, and each self-test names the CAVP vector it embeds.
//!
//! * No hash of a family can be created until its self-test has passed. If it has not run, the
//!   first hash created (by `new`, `Default`, a one-shot, `from_suspended`, or an HMAC, HKDF or
//!   other construction over it) runs it; others created meanwhile wait for that run.
//!   `from_suspended` returns a refusal as `SuspendableError::SelfTestNotPassed` with the status;
//!   the other constructors return no `Result`, so there a refusal is a panic.
//! * A failure of any self-test, SHA-2's or another algorithm's, puts the module in the error
//!   state (`bouncycastle_core::fips::error_state()`) for the rest of the process: creating a
//!   hash panics, and a hash that already exists panics on its next update, final or suspend,
//!   except that a partial-bit final (`do_final_partial_bits` and its `_out` form) returns
//!   `HashError::SelfTestNotPassed`.
//! * An application normally enables it through `bouncycastle-fips`. It may leave the self-tests
//!   to the first use of each family, or run every self-test up front with
//!   `bouncycastle_fips::power_on_self_tests()` first thing in `main`.

#[cfg(feature = "fips")]
mod self_test;
mod sha256;
mod sha512;

#[cfg(feature = "fips")]
pub(crate) use self::self_test::{KatSHA256, KatSHA512};
#[cfg(feature = "fips")]
pub use self::self_test::{
    sha256_self_test, sha256_self_test_status, sha512_self_test, sha512_self_test_status,
};

pub use self::sha256::SHA256Internal;
use self::sha256::{SHA224_H0, SHA256_H0};
pub use self::sha512::SHA512Internal;
use self::sha512::{SHA384_H0, SHA512_H0, sha512t_h0};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{Algorithm, AlgorithmOID, CollisionResistantHash, HashAlgParams};

/*** Imports needed for docs ***/
#[allow(unused_imports)]
use bouncycastle_core::traits::{Hash, Suspendable};
/*** end of doc-only imports ***/

/*** String constants ***/
/// Algorithm name string for SHA224.
pub const SHA224_NAME: &str = "SHA224";
/// Algorithm name string for SHA256.
pub const SHA256_NAME: &str = "SHA256";
/// Algorithm name string for SHA384.
pub const SHA384_NAME: &str = "SHA384";
/// Algorithm name string for SHA512.
pub const SHA512_NAME: &str = "SHA512";
/// Algorithm name string for SHA512/224.
pub const SHA512_224_NAME: &str = "SHA512/224";
/// Algorithm name string for SHA512/256.
pub const SHA512_256_NAME: &str = "SHA512/256";

/*** pub types ***/
/// Public type for SHA224.
pub type SHA224 = SHA256Internal<SHA224Params>;
/// Public type for SHA256.
pub type SHA256 = SHA256Internal<SHA256Params>;
/// Public type for SHA384.
pub type SHA384 = SHA512Internal<SHA384Params>;
/// Public type for SHA512.
pub type SHA512 = SHA512Internal<SHA512Params>;
/// Public type for the SHA-512/t family (FIPS 180-4 s. 5.3.6): SHA-512 with a t-specific initial
/// hash value, truncated to `T` bits.
///
/// This documentation explains how to instantiate the [`SHA512t`] struct from outside the library
/// with a truncation length other than the 224 and 256 specified in FIPS 180-4.
///
/// # Which `T` are accepted
///
/// FIPS 180-4 s. 5.3.6 defines SHA-512/t for every "positive integer without a leading zero such
/// that t < 512, and t is not 384", and then names two members of that family, SHA-512/224 and
/// SHA-512/256, as approved hash algorithms. This type implements the family as the section
/// defines it, with one narrowing of this module's own: `T` must be a multiple of 8, because
/// [`Hash`] produces whole bytes. So `T` may be any multiple of 8 from 8 to 504 other than 384;
/// t = 384 is carved out because SHA-384 (s. 5.3.4) is already "SHA-512 truncated to 384 bits" --
/// same compression function, same 384-bit output -- but predates SHA-512/t and has its own fixed
/// initial hash value rather than one produced by the IV Generation Function below. Letting
/// `T = 384` through here would derive a second, different 384-bit hash under a name already
/// taken, so the standard reserves 384 for SHA-384 instead. Anything else is a compile error
/// naming the rule it broke, raised when the code using it is generated (`cargo build`, not
/// `cargo check`), whether the value is constructed or resumed:
///
/// ```compile_fail
/// use bouncycastle_digest::sha2::SHA512t;
/// // FIPS 180-4 s. 5.3.6: "t is not 384" -- use SHA384, which has its own IV.
/// let _ = SHA512t::<384>::new();
/// ```
///
/// ```compile_fail
/// use bouncycastle_core::traits::Suspendable;
/// use bouncycastle_digest::sha2::{SHA512, SHA512t};
/// // The same rule on the resume path, which never computes an initial hash value.
/// let state = SHA512::new().suspend();
/// let _ = SHA512t::<384>::from_suspended(state);
/// ```
///
/// ```compile_fail
/// use bouncycastle_digest::sha2::SHA512t;
/// // Not a whole number of bytes: this crate requires t to be a multiple of 8.
/// let _ = SHA512t::<100>::new();
/// ```
///
/// ```compile_fail
/// use bouncycastle_digest::sha2::SHA512t;
/// // FIPS 180-4 s. 5.3.6: "t < 512" -- use SHA512 for the untruncated hash.
/// let _ = SHA512t::<512>::new();
/// ```
///
/// # The initial hash value
///
/// What makes SHA-512/t a different hash from "SHA-512, keep the first t bits" is its initial
/// hash value H(0): the eight 64-bit words the compression function starts from. FIPS 180-4
/// s. 5.3.6 requires this of the family -- "Each hash function requires a distinct initial hash
/// value" -- so where s. 5.3.5 fixes H(0) for SHA-512, s. 5.3.6's IV Generation Function derives
/// a fresh one for each t by hashing the ASCII string "SHA-512/t" with a modified SHA-512. Because
/// the starting state differs, a SHA-512/t digest is not a prefix of the SHA-512 digest of the
/// same message, and digests for different t are unrelated to one another rather than prefixes of
/// a common value. H(0) is not a parameter the caller supplies: [`SHA512tParams`] computes it at
/// compile time from `T`, so a new `T` costs nothing at runtime and needs no table, and for
/// t = 224 and t = 256 the result is pinned by `tests/sha2_sha512t_h0_tests.rs` against the words
/// FIPS 180-4 prints in s. 5.3.6.1 and s. 5.3.6.2.
///
/// # Example
///
/// ```
/// use bouncycastle_core::traits::{Algorithm, HashOneShot};
/// use bouncycastle_digest::sha2::{SHA512_256, SHA512t};
///
/// // SHA512t<256> *is* SHA512_256.
/// let digest = SHA512_256::hash(b"abc");
/// assert_eq!(SHA512t::<256>::hash(b"abc"), digest);
///
/// // A custom truncation: 96 bits, so a 12-byte digest.
/// let digest = SHA512t::<96>::hash(b"abc");
/// assert_eq!(digest.len(), 12);
/// assert_eq!(<SHA512t<96> as Algorithm>::ALG_NAME, "SHA512/96");
/// ```
///
/// Only [`SHA512_224`] and [`SHA512_256`] have an assigned [`AlgorithmOID`]; every other `T` is
/// reachable only by naming it in code, as above.
pub type SHA512t<const T: usize> = SHA512Internal<SHA512tParams<T>>;
/// Public type for SHA512/224 (FIPS 180-4 s. 6.6).
pub type SHA512_224 = SHA512t<224>;
/// Public type for SHA512/256 (FIPS 180-4 s. 6.7).
pub type SHA512_256 = SHA512t<256>;

/*** Param traits ***/
mod sealed {
    /// Prevents a parameter set from being defined outside this crate: the five marker types in
    /// this module, and the self-test's own, are the only implementations.
    pub trait Sealed {
        /// Whether the hashes of this parameter set go through the FIPS 140-3 gate: true for
        /// every public one, false only for the self-test's own, which must exist before the
        /// gate opens.
        #[cfg(feature = "fips")]
        const FIPS_GATED: bool = true;
    }
}
impl sealed::Sealed for SHA224Params {}
impl sealed::Sealed for SHA256Params {}
impl sealed::Sealed for SHA384Params {}
impl sealed::Sealed for SHA512Params {}
impl<const T: usize> sealed::Sealed for SHA512tParams<T> {}

/// The SHA-256 family (SHA-224, SHA-256) shares one compression function and differs only in the
/// initial hash value and the output truncation, so each member supplies its H(0) here.
///
/// Sealed: it cannot be implemented outside this crate, so the only parameter sets that exist are
/// the NIST-approved ones below.
///
/// `Clone` so that the hash types' derived `Clone` holds for every parameter set: a hash
/// mid-stream can be forked and finished several ways from one absorbed prefix.
pub trait SHA256InitValue: HashAlgParams + Clone + sealed::Sealed {
    /// The initial hash value H(0), FIPS 180-4 s. 5.3.2 / 5.3.3.
    const H0: [u32; 8];
}

/// The SHA-512 family (SHA-384, SHA-512, SHA-512/t) shares one compression function and differs
/// only in the initial hash value and the output truncation, so each member supplies its H(0) here.
///
/// Sealed for the same reason as [`SHA256InitValue`], and `Clone` for the same reason.
pub trait SHA512InitValue: HashAlgParams + Clone + sealed::Sealed {
    /// The initial hash value H(0), FIPS 180-4 s. 5.3.4 / 5.3.5 / 5.3.6.
    const H0: [u64; 8];
}

/// The public hash types expose the same parameters as their `*Params` marker, so the constants
/// are defined exactly once (on the params struct) and forwarded here.
impl<PARAMS: SHA256InitValue> HashAlgParams for SHA256Internal<PARAMS> {
    const OUTPUT_LEN: usize = PARAMS::OUTPUT_LEN;
    const BLOCK_LEN: usize = PARAMS::BLOCK_LEN;
}
impl<PARAMS: SHA512InitValue> HashAlgParams for SHA512Internal<PARAMS> {
    const OUTPUT_LEN: usize = PARAMS::OUTPUT_LEN;
    const BLOCK_LEN: usize = PARAMS::BLOCK_LEN;
}

/*** SHA224 ***/
/// The parameters for SHA224.
#[derive(Clone)]
pub struct SHA224Params;
impl Algorithm for SHA224Params {
    const ALG_NAME: &'static str = SHA224_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_112bit;
}
impl HashAlgParams for SHA224Params {
    const OUTPUT_LEN: usize = 28;
    const BLOCK_LEN: usize = 64;
}
/// Assigned by NIST in the Computer Security Objects Register: id-sha224 { hashAlgs 4 }
impl AlgorithmOID for SHA224 {
    const OID: &'static [u32] = &[2, 16, 840, 1, 101, 3, 4, 2, 4];
    const OID_DER: &'static [u8] =
        &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x04];
}
impl SHA256InitValue for SHA224Params {
    // FIPS 180-4 s. 6.3 exception 1: H(0) as specified in s. 5.3.2.
    const H0: [u32; 8] = SHA224_H0;
}

/*** SHA256 ***/
/// The parameters for SHA256.
#[derive(Clone)]
pub struct SHA256Params;
impl Algorithm for SHA256Params {
    const ALG_NAME: &'static str = SHA256_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_128bit;
}
/// Assigned by NIST in the Computer Security Objects Register: id-sha256 { hashAlgs 1 }
impl AlgorithmOID for SHA256 {
    const OID: &'static [u32] = &[2, 16, 840, 1, 101, 3, 4, 2, 1];
    const OID_DER: &'static [u8] =
        &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
}
impl HashAlgParams for SHA256Params {
    const OUTPUT_LEN: usize = 32;
    const BLOCK_LEN: usize = 64;
}
impl SHA256InitValue for SHA256Params {
    // FIPS 180-4 s. 6.2.1 step 1: H(0) as specified in s. 5.3.3.
    const H0: [u32; 8] = SHA256_H0;
}

/*** SHA384 ***/
/// The parameters for SHA384.
#[derive(Clone)]
pub struct SHA384Params;
impl Algorithm for SHA384Params {
    const ALG_NAME: &'static str = SHA384_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_192bit;
}
/// Assigned by NIST in the Computer Security Objects Register: id-sha384 { hashAlgs 2 }
impl AlgorithmOID for SHA384 {
    const OID: &'static [u32] = &[2, 16, 840, 1, 101, 3, 4, 2, 2];
    const OID_DER: &'static [u8] =
        &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
}
impl HashAlgParams for SHA384Params {
    const OUTPUT_LEN: usize = 48;
    const BLOCK_LEN: usize = 128;
}
impl SHA512InitValue for SHA384Params {
    // FIPS 180-4 s. 6.5 exception 1: H(0) as specified in s. 5.3.4.
    const H0: [u64; 8] = SHA384_H0;
}

/*** SHA512 ***/
/// The parameters for SHA512.
#[derive(Clone)]
pub struct SHA512Params;
impl Algorithm for SHA512Params {
    const ALG_NAME: &'static str = SHA512_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_256bit;
}
impl HashAlgParams for SHA512Params {
    const OUTPUT_LEN: usize = 64;
    const BLOCK_LEN: usize = 128;
}
/// Assigned by NIST in the Computer Security Objects Register: id-sha512 { hashAlgs 3 }
impl AlgorithmOID for SHA512 {
    const OID: &'static [u32] = &[2, 16, 840, 1, 101, 3, 4, 2, 3];
    const OID_DER: &'static [u8] =
        &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];
}
impl SHA512InitValue for SHA512Params {
    // FIPS 180-4 s. 6.4.1 step 1: H(0) as specified in s. 5.3.5.
    const H0: [u64; 8] = SHA512_H0;
}

/*** SHA-512/t ***/
/// The parameters for SHA-512/t (FIPS 180-4 s. 5.3.6), for a truncation of `T` bits.
///
/// Implemented for every `T` the section defines a hash for, with two restrictions checked when
/// the parameter set is instantiated, so a bad `T` is a compile error rather than a runtime one:
///
/// * FIPS 180-4 s. 5.3.6's own rule, "t is any positive integer without a leading zero such that
///   t < 512, and t is not 384";
/// * this module's additional requirement that `T` be a multiple of 8, since the digest has to be a
///   whole number of bytes.
///
/// See [`SHA512t`] for the accepted range and for what the t-specific initial hash value is.
///
/// HMAC and HKDF exist only over the two approved truncations, [`SHA512_224`] and [`SHA512_256`],
/// which are the `SHA512t` instances implementing `HMACParams`; any other `T`, including the ones
/// whose digest is shorter than HMAC's 32-bit floor, has no HMAC key type:
///
/// ```compile_fail,E0277
/// use bouncycastle_core::symmetric_key::FromAnyKeyMaterial;
/// use bouncycastle_digest::hmac::HMACKey;
/// use bouncycastle_digest::sha2::SHA512t;
/// let _ = <HMACKey<SHA512t<16>> as FromAnyKeyMaterial>::from_key_material;
/// ```
#[derive(Clone)]
pub struct SHA512tParams<const T: usize>;

impl<const T: usize> SHA512tParams<T> {
    /// `"SHA512/t"` with `T` in decimal, NUL-padded; see [`Self::ALG_NAME_STR`].
    const ALG_NAME_BYTES: [u8; sha512::ALG_NAME_BUF_LEN] = {
        sha512::check_t(T);
        sha512::alg_name_bytes(T)
    };

    /// The algorithm name, e.g. `"SHA512/224"`. Built at compile time from `T` because a const
    /// generic cannot be formatted into a `&'static str` directly.
    const ALG_NAME_STR: &'static str = {
        let bytes: &'static [u8; sha512::ALG_NAME_BUF_LEN] = &Self::ALG_NAME_BYTES;
        let (name, _padding) = bytes.split_at(sha512::alg_name_len(T));
        match core::str::from_utf8(name) {
            Ok(name) => name,
            // unreachable: alg_name_bytes writes only ASCII.
            Err(_) => panic!("SHA-512/t algorithm name is not UTF-8"),
        }
    };
}

impl<const T: usize> Algorithm for SHA512tParams<T> {
    const ALG_NAME: &'static str = Self::ALG_NAME_STR;
    /// SP 800-107 Rev 1 Table 1: a t-bit digest offers t/2 bits of collision resistance, rounded
    /// down to a modelled level. This reproduces the values the two approved truncations carry:
    /// 112-bit for SHA-512/224 and 128-bit for SHA-512/256.
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::from_bits(T / 2);
}
impl<const T: usize> HashAlgParams for SHA512tParams<T> {
    /// FIPS 180-4 s. 6.6 / s. 6.7 exception 2: truncated to the left-most `T` bits. `T` is a
    /// multiple of 8, so this is exact. `check_t` runs here as well as in `H0`, so that a value
    /// resumed from a suspended state, which never reads `H0`, is held to the same rules.
    const OUTPUT_LEN: usize = {
        sha512::check_t(T);
        T / 8
    };
    const BLOCK_LEN: usize = 128; // FIPS 180-4 Figure 1: block size 1024 bits
}
impl<const T: usize> SHA512InitValue for SHA512tParams<T> {
    /// FIPS 180-4 s. 5.3.6: H(0) from the IV Generation Function. For t = 224 and t = 256 this is
    /// the value listed in s. 5.3.6.1 / s. 5.3.6.2, pinned against those words by
    /// `tests/sha2_sha512t_h0_tests.rs`.
    const H0: [u64; 8] = sha512t_h0(T);
}

// The two approved truncations get everything else from the generic impls above; only their
// object identifiers, which exist for no other t, are specific to them.

/*** SHA512/224 ***/
/// Assigned by NIST in the Computer Security Objects Register: id-sha512-224 { hashAlgs 5 }
impl AlgorithmOID for SHA512_224 {
    const OID: &'static [u32] = &[2, 16, 840, 1, 101, 3, 4, 2, 5];
    const OID_DER: &'static [u8] =
        &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x05];
}

/*** SHA512/256 ***/
/// Assigned by NIST in the Computer Security Objects Register: id-sha512-256 { hashAlgs 6 }
impl AlgorithmOID for SHA512_256 {
    const OID: &'static [u32] = &[2, 16, 840, 1, 101, 3, 4, 2, 6];
    const OID_DER: &'static [u8] =
        &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x06];
}

/*** Collision resistance ***/
impl CollisionResistantHash for SHA224 {}
impl CollisionResistantHash for SHA256 {}
impl CollisionResistantHash for SHA384 {}
impl CollisionResistantHash for SHA512 {}

// SHA-512/t carries the marker where it reports a strength, which is for t of 224 and up. One
// impl per t, since stable Rust cannot bound a const parameter: every multiple of 8 from 224
// below 512, less 384, which FIPS 180-4 s. 5.3.6 excludes.
macro_rules! sha512t_collision_resistant {
    ($($t:literal)*) => {$(
        impl CollisionResistantHash for SHA512t<$t> {}
        const _: () = assert!($t >= 224 && $t / 8 == <SHA512t<$t> as HashAlgParams>::OUTPUT_LEN);
    )*};
}
sha512t_collision_resistant!(
    224 232 240 248 256 264 272 280 288 296 304 312 320 328 336 344 352 360 368 376
    392 400 408 416 424 432 440 448 456 464 472 480 488 496 504
);

pub use sha256::SUSPENDED_SHA256_STATE_LEN;
pub use sha512::SUSPENDED_SHA512_STATE_LEN;
