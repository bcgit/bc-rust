//! Implements SHA3 as per NIST FIPS 202, and the SHA-3 derived functions of NIST SP 800-185.
//!
//! This module provides the following primitives:
//!
//! * SHA3 [`Hash`] functions.
//! * SHAKE [`XOF`] functions.
//! * The SP 800-185 functions: cSHAKE ([`XOF`]), KMAC ([`MACGenerator`] / [`MACVerifier`]
//!   workers, from a `KMAC128Key` / `KMAC256Key`), ParallelHash ([`Hash`]) and its
//!   arbitrary-output-length form ParallelHashXOF ([`XOF`]), KMACXOF ([`XOF`]), and TupleHash
//!   and TupleHashXOF, which take their input an element at a time and so implement neither.
//!
//! # Usage Examples
//! ## Hash
//! Hash functionality is accessed via the [`Hash`] trait,
//! which is implemented by [`SHA3_224`], [`SHA3_256`], [`SHA3_384`] and [`SHA3_512`].
//!
//! The simplest usage is via the one-shot functions.
//! ```
//! use bouncycastle_core::traits::HashOneShot;
//! use bouncycastle_digest::sha3;
//!
//! let data: &[u8] = b"Hello, world!";
//! let output: Vec<u8> = sha3::SHA3_256::hash(data);
//! ```
//!
//! More advanced usage will require creating a SHA3 or SHAKE object to hold state between successive calls,
//! for example if input is received in chunks and not all available at the same time:
//!
//! ```
//! use bouncycastle_core::traits::Hash;
//! use bouncycastle_digest::sha3;
//!
//! let data: &[u8] = b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x0C\x0D\x0E\x0F
//!                     \x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1A\x1B\x1C\x1D\x1E\x1F
//!                     \x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x0C\x0D\x0E\x0F
//!                     \x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1A\x1B\x1C\x1D\x1E\x1F";
//! let mut sha3 = sha3::SHA3_256::new();
//!
//! for chunk in data.chunks(16) {
//!     sha3.do_update(chunk);
//! }
//!
//! let output: Vec<u8> = sha3.do_final();
//! ```
//!
//! It is also possible to provide input where the final byte contains less than 8 bits of data (ie is a partial byte).
//! The partial byte is taken as it arrives in the final octet of an ASN.1 BIT STRING: the message bits are
//! its most significant bits, leading bit first, and the low "unused" bits are ignored (the reversal into
//! the FIPS 202 Appendix B.1 bit order that Keccak absorbs is done internally). For example, the following
//! code uses only the top 3 bits of the final byte:
//! ```
//! use bouncycastle_core::traits::Hash;
//! use bouncycastle_digest::sha3;
//!
//! let data: &[u8] = b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x0C\x0D\x0E\x0F";
//! let mut sha3 = sha3::SHA3_256::new();
//! sha3.do_update(&data[..data.len()-1]);
//! let final_byte = data[data.len()-1];
//! let output: Vec<u8> = sha3.do_final_partial_bits(final_byte, 3).expect("Failed to finalize hash state.");
//! ```
//!
//! ## XOF
//! SHA3 offers Extendable-Output Functions in the form of SHAKE, which is accessed through the [`XOF`] trait,
//! which is implemented by [`SHAKE128`] and [`SHAKE256`].
//! [`XOF`] extends [`Hash`] -- SHAKE *is* a hash -- and adds the ability to choose the output length.
//!
//! The simplest usage is via the static functions. The following example produces a 16 byte (128-bit) and 16KiB output:
//!```
//! use bouncycastle_core::traits::XOFOneShot;
//! use bouncycastle_core::traits::XOF;
//! use bouncycastle_digest::sha3;
//!
//! let data: &[u8] = b"Hello, world!";
//! let output_16byte: Vec<u8> = sha3::SHAKE128::xof(data, 16);
//! let output_16KiB: Vec<u8> = sha3::SHAKE128::xof(data, 16 * 1024);
//! ```
//!
//! [`XOF`] extends [`Hash`], so SHAKE takes input through [`Hash::do_update`] like any other hash.
//! Output is where they differ: [`XOF::into_squeezer`] ends the input phase and returns an
//! [`XOFSqueezer`], whose
//! [`do_output`](bouncycastle_core::traits::XOFSqueezer::do_output) can be called as many times as you
//! like, each call continuing one stream.
//!
//! Absorbing after output has begun is not an error you can make: `into_squeezer` consumes the
//! SHAKE, so there is no value left to call [`Hash::do_update`] on.
//!
//! The following code produces the same output as the previous example:
//!```
//! use bouncycastle_core::traits::{Hash, XOF, XOFSqueezer};
//! use bouncycastle_digest::sha3;
//!
//! let data: &[u8] = b"Hello, world!";
//! let mut shake = sha3::SHAKE128::new();
//! shake.do_update(data);
//! let output_16byte: Vec<u8> = shake.into_squeezer().do_output(16);
//!
//! let mut shake = sha3::SHAKE128::new().into_squeezer();
//! let mut output_16KiB: Vec<u8> = vec![];
//! for i in 0..16 { output_16KiB.extend_from_slice(&shake.do_output(1024)) }
//! ```
//!
//! Because [`XOF`] extends [`Hash`], SHAKE can also be used wherever a hash is wanted:
//! [`Hash::do_final`] produces the nominal digest size, 32 bytes for SHAKE128 and 64 for SHAKE256
//! (the length at which the output carries the full security level), and the one-shot
//! [`HashOneShot::hash`] does the same.
//!
//! ## HMAC
//! HMAC over these hashes is in [`crate::hmac`].
//!
//! ## KMAC, TupleHash and ParallelHash
//! The SP 800-185 defines "SHA-3 Derived Functions" KMAC, ParallelHash, and TupleHash, which are
//! functions built on top of SHAKE with further domain-separating inputs bound into the computation.
//! Each takes a customization string `S`, which may be empty; instances with
//! different `S` are unrelated functions (SP 800-185 Sec 8.2.2).
//!
//! The building block is cSHAKE ([`CSHAKE128`], [`CSHAKE256`]), a XOF the caller customizes with
//! `S`. Its other string, the function name `N`, is not for callers: SP 800-185 Sec 3.2 has it
//! "used by NIST to define functions based on cSHAKE. When no function other than cSHAKE is
//! desired, N is set to the empty string." Pass `N` empty and put everything of your own in `S`.
//!
//! ### KMAC
//! KMAC is reached through a [`KMAC128Key`] / [`KMAC256Key`], which hands out [`MACGenerator`] /
//! [`MACVerifier`] workers. The key takes material tagged [`KeyType::MACKey`]; its const parameter
//! is the output length `L` in bytes, 32 for `KMAC128Key` and 64 for `KMAC256Key` unless named,
//! bound into the function rather than a truncation of it (see [`KMAC128`]), and
//! [`KMACKeyInternal::from_key_material_with_customization`] chooses `S`:
//! ```
//! use bouncycastle_core::key_material::{KeyMaterial256, KeyType};
//! use bouncycastle_core::symmetric_key::{FromAnyKeyMaterial, MACGenerationKey, MACVerificationKey};
//! use bouncycastle_core::traits::MACGenerator;
//! use bouncycastle_digest::sha3::KMAC128Key;
//!
//! let material = KeyMaterial256::from_bytes_as_type(&[0x42u8; 32], KeyType::MACKey).unwrap();
//! let key: KMAC128Key = KMAC128Key::from_key_material(&material).unwrap();
//!
//! let tag: [u8; 32] = key.mac(b"Hello, world!");
//! assert!(key.verify(b"Hello, world!", &tag).is_ok());
//!
//! // 16-byte tags, under a customization string: a different function, so a different key.
//! let short =
//!     KMAC128Key::<16>::from_key_material_with_customization(&material, b"My Tagged Application")
//!         .unwrap();
//! let mut kmac = short.create_generator();
//! kmac.do_update(b"Hello, ");
//! kmac.do_update(b"world!");
//! let tag: [u8; 16] = kmac.do_final();
//! ```
//!
//! ### KMACXOF
//! KMACXOF, is an arbitrary-output-length form of KMAC and it implements the [`XOF`] trait.
//! It is a separate function from its fixed-length counterpart since its *final* read (the inherent `xof`,
//! [`XOFSqueezer::do_output_final`]) binds its output length so that outputs of different lengths,
//! even over the same input, are completely unrelated (ie they don't have the problem that one is
//! a prefix of the other).
//!
//! See [`KMACXOF128`] for detail.
//!
//! Example of `KMACXOF128`:
//! ```
//! # #[cfg(feature = "alloc")] {
//! use bouncycastle_core::key_material::{KeyMaterial256, KeyType};
//! use bouncycastle_core::symmetric_key::{FromAnyKeyMaterial, MACGenerationKey};
//! use bouncycastle_core::traits::{Hash, XOF, XOFSqueezer};
//! use bouncycastle_digest::sha3::{KMAC128Key, KMACXOF128};
//!
//! let key = KeyMaterial256::from_bytes_as_type(&[0x42u8; 32], KeyType::MACKey).unwrap();
//!
//! let mut kmac = KMACXOF128::new(&key, b"", false).unwrap();
//! kmac.do_update(b"Hello, world!");
//! let mut squeezer = kmac.into_squeezer();
//! let first: Vec<u8> = squeezer.do_output(16);
//! let more: Vec<u8> = squeezer.do_output(1024);
//!
//! // A final read of 32 bytes is KMAC128 at its nominal length, not a prefix of the stream above.
//! let bound: Vec<u8> = KMACXOF128::new(&key, b"", false).unwrap().xof(b"Hello, world!", 32);
//! assert_eq!(bound, KMAC128Key::<32>::from_key_material(&key).unwrap().mac(b"Hello, world!"));
//! assert_ne!(bound[..16], first[..]);
//! # }
//! ```
//!
//! ### ParallelHash
//! ParallelHash (SP 800-185 Sec 6) cuts the input into `B`-byte blocks, hashes each block on its
//! own, and puts the block hashes through one cSHAKE under the function name "ParallelHash"
//! (Sec 6.1). The block size is part of the function, as the customization string and the output
//! length are.
//!
//!```
//! use core::num::NonZeroUsize;
//! use bouncycastle_digest::sha3::ParallelHash128;
//!
//! let block_size = NonZeroUsize::new(8192).unwrap();
//! let output: [u8; 32] = ParallelHash128::<32>::new(block_size, b"").hash(b"Hello, world!");
//! ```
//!
//! ### ParallelHashXOF
//! ParallelHashXOF, is an arbitrary-output-length form of ParallelHash and it implements the [`XOF`] trait.
//! It is a separate function from its fixed-length counterpart since its *final* read (the inherent `xof`,
//! [`XOFSqueezer::do_output_final`]) binds its output length so that outputs of different lengths,
//! even over the same input, are completely unrelated (ie they don't have the problem that one is
//! a prefix of the other).
//!
//! See [`ParallelHash128`] for detail.
//!
//! Example of `ParallelHashXOF128`:
//! ```
//! # #[cfg(feature = "alloc")] {
//! use core::num::NonZeroUsize;
//! use bouncycastle_core::traits::{Hash, XOF, XOFSqueezer};
//! use bouncycastle_digest::sha3::{ParallelHash128, ParallelHashXOF128};
//!
//! let block_size = NonZeroUsize::new(8192).unwrap();
//! let mut parallelhash = ParallelHashXOF128::new(block_size, b"");
//! parallelhash.do_update(b"Hello, world!");
//! let mut squeezer = parallelhash.into_squeezer();
//! let first: Vec<u8> = squeezer.do_output(16);
//! let more: Vec<u8> = squeezer.do_output(1024);
//!
//! let bound: Vec<u8> = ParallelHashXOF128::new(block_size, b"").xof(b"Hello, world!", 32);
//! assert_eq!(bound, ParallelHash128::<32>::new(block_size, b"").hash(b"Hello, world!"));
//! assert_ne!(bound[..16], first[..]);
//! # }
//! ```
//!
//! ### TupleHash
//! TupleHash hashes a sequence of strings rather than one string, so `TupleHash( ("ab", "cd") )`
//! and `TupleHash( ("a", "bcd") )` are unrelated. An element is appended whole, with
//! `do_update_element`; for that reason the TupleHash types do not implement [`Hash`], whose
//! `do_update` promises that the chunking of the input does not matter.
//!```
//! use bouncycastle_digest::sha3::TupleHash128;
//!
//! // .hash_tuple() takes tuples as an array of arrays
//! let tuple: [&[u8]; 2] = [b"user id", b"session"];
//! let output: [u8; 32] = TupleHash128::<32>::new(b"").hash_tuple(&tuple);
//!
//! // The same computation, one element per .do_update_element()
//! let mut th = TupleHash128::<32>::new(b"");
//! th.do_update_element(b"user id");
//! th.do_update_element(b"session");
//! assert_eq!(th.do_final(), output);
//! ```
//!
//! ### TupleHashXOF
//! TupleHashXOF is the arbitrary-output-length form. It is a separate function from its
//! fixed-length counterpart, and its squeezer's *final* read
//! ([`XOFSqueezer::do_output_final`]) binds the output length, so that outputs of different
//! lengths over the same input are unrelated.
//!
//! See [`TupleHashXOF128`] for detail.
//!```
//! # #[cfg(feature = "alloc")] {
//! use bouncycastle_core::traits::XOFSqueezer;
//! use bouncycastle_digest::sha3::{TupleHash128, TupleHashXOF128};
//!
//! let mut tuplehash = TupleHashXOF128::new(b"");
//! tuplehash.do_update_element(b"Hello, world!");
//! let mut squeezer = tuplehash.into_squeezer();
//! let first: Vec<u8> = squeezer.do_output(16);
//! let more: Vec<u8> = squeezer.do_output(1024);
//!
//! let bound: Vec<u8> = TupleHashXOF128::new(b"").output_for(&[b"Hello, world!"]).do_output_final(32);
//! assert_eq!(bound, TupleHash128::<32>::new(b"").hash_tuple(&[b"Hello, world!"]));
//! assert_ne!(bound[..16], first[..]);
//! # }
//! ```
//!
//! # Cloning mid-stream
//!
//! Every hash, XOF and SP 800-185 type here is [`Clone`], and forks mid-stream as shown for
//! [SHA-2](crate::sha2#cloning-mid-stream).
//!
//! # Suspending and resuming execution
//!
//! When hashing a large message, it can be advantageous to be able to suspend the operation
//! to a cache and resume it later; for example if waiting for the message to stream over a slow network
//! connection.
//!
//! For this reason, every SHA3, SHAKE and SP 800-185 type impls [`Suspendable`], squeezers included,
//! so a long output stream can be paused as well as a long input. HMAC is keyed and does not
//! suspend: a message in progress is paused by holding its worker.
//!
//!```rust
//! use bouncycastle_digest::sha3;
//! use bouncycastle_core::traits::{Hash, Suspendable};
//!
//! let msg_part1 = b"The quick brown fox";
//! let msg_part2 = b" jumped over the lazy dog";
//!
//! let mut sha3 = sha3::SHA3_256::new();
//! sha3.do_update(msg_part1);
//!
//! // suspend the in-progress extract while "waiting" for the second part of the message.
//! let serialized_state = sha3.suspend();
//!
//! // ...
//! // do other things in the meantime
//! // ...
//!
//! // ... later, possibly on another host: resume from the serialized state.
//! let mut sha3_resumed = sha3::SHA3_256::from_suspended(serialized_state).unwrap();
//! sha3_resumed.do_update(msg_part2);
//! let h: Vec<u8> = sha3_resumed.do_final();
//! ```
//!
//! # Memory Usage
//!
//! Everything here shares the same Keccak-f\[1600\] sponge, so sizes differ only by the bookkeeping
//! each function adds; ParallelHash carries a second sponge for the block being filled. No heap
//! memory is used by the algorithms themselves; the `Vec<u8>`-returning convenience methods
//! allocate only the output buffer, and the `*_out` variants allocate nothing.
//!
//! | Object                                                          | Size (bytes) |
//! |-----------------------------------------------------------------|--------------|
//! | `SHA3_224` .. `SHA3_512`, `SHAKE128/256`, `SHAKESqueezer`       | 424          |
//! | `CSHAKE128/256`, `KMACXOF128/256`, `TUPLEHASHXOF128/256`, `CSHAKESqueezer` | 432 |
//! | `KMAC128/256`                                                   | 432          |
//! | `KMAC128Key`/`KMAC256Key`                                       | 440          |
//! | `TUPLEHASH128/256`                                              | 440          |
//! | `PARALLELHASHXOF128/256`                                        | 880          |
//! | `PARALLELHASH128/256`                                           | 888          |
//!
//! Suspended states, as `SUSPENDED_*_STATE_LEN`:
//!
//! | State                                                           | Size (bytes) |
//! |-----------------------------------------------------------------|--------------|
//! | SHA3, SHAKE and `SHAKESqueezer`                                 | 405          |
//! | cSHAKE, KMACXOF, TupleHashXOF, `CSHAKESqueezer`                 | 406          |
//! | KMAC, TupleHash                                                 | 414          |
//! | ParallelHashXOF                                                 | 832          |
//! | ParallelHash                                                    | 840          |
//!
//! Sizes are `core::mem::size_of` values reported by
//! `mem_usage_benches/src/bench_sha3_mem_usage.rs`
//! (`cargo run --release -p mem_usage_benches --bin bench_sha3_mem_usage`), which also has valgrind
//! massif entry points for measuring peak stack usage of the hash, XOF and suspend/resume paths.
//!
//! # 🚨 Security Considerations 🚨
//!
//! * SHA3-224/256/384/512 offer 112/128/192/256 bits of collision resistance respectively; SHAKE128
//!   and SHAKE256 offer 128 and 256 bits of security for output lengths at least twice that size
//!   (FIPS 202 Appendix A.1).
//! * SHAKE is an XOF, not a hash: `SHAKE128(m, 32)` is a prefix of `SHAKE128(m, 64)`. If the output
//!   length must be bound to the digest, include it in the message (FIPS 202 Appendix A.2).
//! * The sponge state and queue are held in [`bouncycastle_utils::secret::Secret`] and zeroized on
//!   drop, where the value then is. [`XOF::into_squeezer`] returns a copy of the sponge and
//!   zeroizes the one it was given, but the caller's own moves of the XOF and of the squeezer
//!   wipe nothing, and a copy of the state, from which what was absorbed can be computed back,
//!   may stay on the caller's stack. An XOF of this module that has absorbed a secret is
//!   finished with `finish_squeezer` instead ([`SHAKEInternal::finish_squeezer`]), which lends
//!   out the squeezer where the sponge sits, as BLAKE3's types do; Ascon's XOFs do not have it.
//!   A value finished that way is to be dropped: giving it more input, or finishing it any
//!   other way, panics.
//! * The Keccak-f permutation spills lanes of the state to its stack frame, and those are the
//!   message, the key or the output of whatever is hashed, so it runs in a frame of its own
//!   that is overwritten after every call. The overwrite is sized for an optimised build
//!   (checked on x86-64 and aarch64): an unoptimised build's larger frame is not covered. It
//!   costs 3 to 4% of hashing time on x86-64 and 336 bytes of stack below the caller.
//! * KMAC's security rests on its key and output lengths (SP 800-185 Sec 8.4): the key check is
//!   [`KMACKeyInternal::from_key_material_with_customization`]'s, with its `_allow_weak`
//!   form as the bypass, and
//!   the output length is the key type's const parameter, with a length shorter than 8 bytes the
//!   caller's to justify (Sec 8.4.2: never below 4, and below 8 only after a risk analysis).
//! * cSHAKE has SHAKE's prefix property; the fixed-length KMAC, TupleHash and ParallelHash do
//!   not, because the output length is bound in, but their XOF forms read as a stream do
//!   (Sec 8.2.2).
//! * A customization string is not a key: for any `N` and `S`, cSHAKE has exactly SHAKE's
//!   security (Sec 8.2.1). It separates instances; it does not strengthen them.
//! * A suspended KMAC or KMACXOF state inverts to the key, as a suspended HMAC-SHA3 state does
//!   (see [`crate::hmac`]): store it as securely as the key.
//!
//! # The `fips` feature
//!
//! With the crate's off-by-default `fips` cargo feature, SHA-3 carries its FIPS 140-3 power-on
//! self-test (CAST), `self_test()`, which covers every function in this module, with
//! `self_test_status()`. This is a self-test, not a validated module; the `bouncycastle-fips`
//! crate documents the requirements, and `self_test()` names the ACVP vectors it embeds.
//!
//! * No SHA-3, SHAKE, cSHAKE, KMAC, TupleHash or ParallelHash object, and no HMAC over SHA-3, can
//!   be made or resumed until the self-test has passed. If it has not run, the first one made (by
//!   `new`, `Default`, a one-shot, a key, or `from_suspended`) runs it; others made meanwhile wait
//!   for that run. A KMAC key's constructor returns a refusal as `MACError::SelfTestNotPassed`,
//!   and `from_suspended` as `SuspendableError::SelfTestNotPassed`, with the status; the other
//!   constructors return no `Result`, so there a refusal is a panic. (A KMAC key's constructor
//!   also panics if another thread's self-test fails between its gate and the making of its
//!   sponge.)
//! * A failure of any self-test, SHA-3's or another algorithm's, puts the module in the error
//!   state (`bouncycastle_core::fips::error_state()`) for the rest of the process: making an
//!   object panics, resuming one is refused as above, and one that already exists panics on its
//!   next update, squeeze, final or suspend, except that a hash's partial-bit final
//!   (`do_final_partial_bits` and its `_out` form) returns `HashError::SelfTestNotPassed`. A
//!   XOF's partial-bit squeezer (`into_squeezer_partial_bits`, `finish_squeezer_partial_bits`)
//!   panics like the rest.
//! * An application normally enables it through `bouncycastle-fips`. It may leave the self-test
//!   to the first use of SHA-3, or run every self-test up front with
//!   `bouncycastle_fips::power_on_self_tests()` first thing in `main`.

use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{Algorithm, AlgorithmOID, CollisionResistantHash, HashAlgParams};

// imports needed for docs
#[allow(unused_imports)]
use bouncycastle_core::errors::HashError;
#[allow(unused_imports)]
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
#[allow(unused_imports)]
use bouncycastle_core::traits::{
    Hash, HashOneShot, MACGenerator, MACVerifier, Suspendable, XOF, XOFSqueezer,
};
// end of doc-only imports

pub(crate) mod kmac;
pub(crate) mod parallelhash;
pub(crate) mod tuplehash;

mod cshake;
mod keccak;
#[cfg(feature = "fips")]
mod self_test;
mod sha3;
mod shake;

/*** String constants ***/
/// Algorithm name string for SHA3-224, as used by the factories and CLI.
pub const SHA3_224_NAME: &str = "SHA3-224";
/// Algorithm name string for SHA3-256, as used by the factories and CLI.
pub const SHA3_256_NAME: &str = "SHA3-256";
/// Algorithm name string for SHA3-384, as used by the factories and CLI.
pub const SHA3_384_NAME: &str = "SHA3-384";
/// Algorithm name string for SHA3-512, as used by the factories and CLI.
pub const SHA3_512_NAME: &str = "SHA3-512";
/// Algorithm name string for SHAKE128, as used by the factories and CLI.
pub const SHAKE128_NAME: &str = "SHAKE128";
/// Algorithm name string for SHAKE256, as used by the factories and CLI.
pub const SHAKE256_NAME: &str = "SHAKE256";

/*** pub types ***/
pub use keccak::{KeccakSize, SUSPENDED_SHA3_STATE_LEN};
#[cfg(feature = "fips")]
pub use self_test::{self_test, self_test_status};

pub use sha3::SHA3Internal;

pub use shake::{SHAKEBorrowedSqueezer, SHAKEInternal, SHAKESqueezer};

pub use kmac::{
    KMAC_MAX_OUTPUT_LEN, KMAC_MIN_OUTPUT_LEN, KMAC128, KMAC128_NAME, KMAC128Key, KMAC256,
    KMAC256_NAME, KMAC256Key, KMACInternal, KMACKeyInternal, KMACXOF128, KMACXOF128_NAME,
    KMACXOF256, KMACXOF256_NAME, KMACXOFInternal, SUSPENDED_KMAC_STATE_LEN,
    SUSPENDED_KMACXOF_STATE_LEN,
};

pub use parallelhash::{
    PARALLELHASH_MAX_OUTPUT_LEN, PARALLELHASH128_NAME, PARALLELHASH256_NAME,
    PARALLELHASHXOF128_NAME, PARALLELHASHXOF256_NAME, ParallelHash128, ParallelHash256,
    ParallelHashInternal, ParallelHashXOF128, ParallelHashXOF256, ParallelHashXOFInternal,
    SUSPENDED_PARALLELHASH_STATE_LEN, SUSPENDED_PARALLELHASHXOF_STATE_LEN,
};

pub use tuplehash::{
    SUSPENDED_TUPLEHASH_STATE_LEN, SUSPENDED_TUPLEHASHXOF_STATE_LEN, TUPLEHASH_MAX_OUTPUT_LEN,
    TUPLEHASH128_NAME, TUPLEHASH256_NAME, TUPLEHASHXOF128_NAME, TUPLEHASHXOF256_NAME, TupleHash128,
    TupleHash256, TupleHashInternal, TupleHashXOF128, TupleHashXOF256, TupleHashXOFInternal,
};

pub use cshake::{
    CSHAKE128, CSHAKE256, CSHAKEBorrowedSqueezer, CSHAKEInternal, CSHAKESqueezer,
    SUSPENDED_CSHAKE_SQUEEZER_STATE_LEN, SUSPENDED_CSHAKE_STATE_LEN,
};

/// Public type for SHA3_224.
pub type SHA3_224 = SHA3Internal<SHA3_224Params>;
/// Public type for SHA3_256.
pub type SHA3_256 = SHA3Internal<SHA3_256Params>;
/// Public type for SHA3_384.
pub type SHA3_384 = SHA3Internal<SHA3_384Params>;
/// Public type for SHA3_512.
pub type SHA3_512 = SHA3Internal<SHA3_512Params>;
/// Public type for SHAKE128.
pub type SHAKE128 = SHAKEInternal<SHAKE128Params>;
/// Public type for SHAKE256.
pub type SHAKE256 = SHAKEInternal<SHAKE256Params>;

/*** Param traits ***/

mod sealed {
    pub trait Sealed {}
}

/// The parameter set of a SHA-3 hash. Sealed: the only implementations are the four FIPS 202
/// parameter sets in this module, so `SHA3Internal` cannot be instantiated over anything else.
pub trait SHA3Params: HashAlgParams + Clone + sealed::Sealed {
    /// The security strength, which fixes the capacity and the rate.
    const SIZE: KeccakSize;
    /// A tag, unique across all SHA3 *and* SHAKE variants, identifying which variant produced a
    /// serialized state. Distinguishing same-rate variants (e.g. SHA3-256 vs SHAKE256) requires
    /// this to be distinct from every value used by [`SHAKEParams::STATE_TAG`]. Never reuse a value.
    const STATE_TAG: u8;
}

/// The public hash types expose the same parameters as their `*Params` marker, so the constants
/// are defined exactly once (on the params struct) and forwarded here.
impl<PARAMS: SHA3Params> HashAlgParams for SHA3Internal<PARAMS> {
    const OUTPUT_LEN: usize = PARAMS::OUTPUT_LEN;
    const BLOCK_LEN: usize = PARAMS::BLOCK_LEN;
}

/// The parameters for SHA3_224.
#[derive(Clone)]
pub struct SHA3_224Params;
impl Algorithm for SHA3_224Params {
    const ALG_NAME: &'static str = SHA3_224_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_112bit;
}
impl HashAlgParams for SHA3_224Params {
    const OUTPUT_LEN: usize = 28;
    const BLOCK_LEN: usize = 144; // FIPS 202 Table 3
}
impl sealed::Sealed for SHA3_224Params {}
impl SHA3Params for SHA3_224Params {
    const SIZE: KeccakSize = KeccakSize::_224;
    const STATE_TAG: u8 = 1;
}
/// Assigned by NIST in the Computer Security Objects Register: id-sha3-224 { hashAlgs 7 }
impl AlgorithmOID for SHA3_224 {
    const OID: &'static [u32] = &[2, 16, 840, 1, 101, 3, 4, 2, 7];
    const OID_DER: &'static [u8] =
        &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x07];
}

/// The parameters for SHA3_256.
#[derive(Clone)]
pub struct SHA3_256Params;
impl Algorithm for SHA3_256Params {
    const ALG_NAME: &'static str = SHA3_256_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_128bit;
}
impl HashAlgParams for SHA3_256Params {
    const OUTPUT_LEN: usize = 32;
    const BLOCK_LEN: usize = 136; // FIPS 202 Table 3
}
impl sealed::Sealed for SHA3_256Params {}
impl SHA3Params for SHA3_256Params {
    const SIZE: KeccakSize = KeccakSize::_256;
    const STATE_TAG: u8 = 2;
}
/// Assigned by NIST in the Computer Security Objects Register: id-sha3-256 { hashAlgs 8 }
impl AlgorithmOID for SHA3_256 {
    const OID: &'static [u32] = &[2, 16, 840, 1, 101, 3, 4, 2, 8];
    const OID_DER: &'static [u8] =
        &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x08];
}
/// The parameters for SHA3_384.
#[derive(Clone)]
pub struct SHA3_384Params;
impl Algorithm for SHA3_384Params {
    const ALG_NAME: &'static str = SHA3_384_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_192bit;
}
impl HashAlgParams for SHA3_384Params {
    const OUTPUT_LEN: usize = 48;
    const BLOCK_LEN: usize = 104; // FIPS 202 Table 3
}
impl sealed::Sealed for SHA3_384Params {}
impl SHA3Params for SHA3_384Params {
    const SIZE: KeccakSize = KeccakSize::_384;
    const STATE_TAG: u8 = 3;
}
/// Assigned by NIST in the Computer Security Objects Register: id-sha3-384 { hashAlgs 9 }
impl AlgorithmOID for SHA3_384 {
    const OID: &'static [u32] = &[2, 16, 840, 1, 101, 3, 4, 2, 9];
    const OID_DER: &'static [u8] =
        &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x09];
}
/// The parameters for SHA3_512.
#[derive(Clone)]
pub struct SHA3_512Params;
impl Algorithm for SHA3_512Params {
    const ALG_NAME: &'static str = SHA3_512_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_256bit;
}
impl HashAlgParams for SHA3_512Params {
    const OUTPUT_LEN: usize = 64;
    const BLOCK_LEN: usize = 72; // FIPS 202 Table 3
}
impl sealed::Sealed for SHA3_512Params {}
impl SHA3Params for SHA3_512Params {
    const SIZE: KeccakSize = KeccakSize::_512;
    const STATE_TAG: u8 = 4;
}
/// Assigned by NIST in the Computer Security Objects Register: id-sha3-512 { hashAlgs 10 }
impl AlgorithmOID for SHA3_512 {
    const OID: &'static [u32] = &[2, 16, 840, 1, 101, 3, 4, 2, 10];
    const OID_DER: &'static [u8] =
        &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0a];
}

/// The parameter set of a SHAKE, and so of every SP 800-185 function built on it. Sealed, as
/// [`SHA3Params`] is: the two FIPS 202 parameter sets are the only implementations.
pub trait SHAKEParams: Algorithm + Clone + sealed::Sealed {
    /// The security strength, which fixes the capacity and the rate.
    const SIZE: KeccakSize;
    /// See [`SHA3Params::STATE_TAG`]. Must be distinct from every SHA3 *and* SHAKE variant's tag.
    const STATE_TAG: u8;
    /// The sponge rate in bytes: `(1600 - 2c) / 8`, 168 for SHAKE128 and 136 for SHAKE256.
    /// SP 800-185 Sec 3.3 pads cSHAKE's encoded strings to a multiple of it.
    const RATE_BYTES: usize = Self::SIZE.rate_bits() / 8;
    /// The name of the cSHAKE built on this parameter set.
    const CSHAKE_ALG_NAME: &'static str;
    /// The name of the KMAC built on this parameter set.
    const KMAC_ALG_NAME: &'static str;
    /// The name of the KMACXOF built on this parameter set.
    const KMACXOF_ALG_NAME: &'static str;
    /// The name of the TupleHash built on this parameter set.
    const TUPLEHASH_ALG_NAME: &'static str;
    /// The name of the TupleHashXOF built on this parameter set.
    const TUPLEHASHXOF_ALG_NAME: &'static str;
    /// The name of the ParallelHash built on this parameter set.
    const PARALLELHASH_ALG_NAME: &'static str;
    /// The name of the ParallelHashXOF built on this parameter set.
    const PARALLELHASHXOF_ALG_NAME: &'static str;
    /// The first of eight state tags for the SP 800-185 functions built on this parameter set,
    /// which follow it in the order below. The same rule as [`SHA3Params::STATE_TAG`]: distinct
    /// from every other tag in the module, and never reused.
    const SP800_185_STATE_TAG_BASE: u8;
    /// The state tag of cSHAKE.
    const CSHAKE_STATE_TAG: u8 = Self::SP800_185_STATE_TAG_BASE;
    /// The state tag of KMAC.
    const KMAC_STATE_TAG: u8 = Self::SP800_185_STATE_TAG_BASE + 1;
    /// The state tag of KMACXOF.
    const KMACXOF_STATE_TAG: u8 = Self::SP800_185_STATE_TAG_BASE + 2;
    /// The state tag of TupleHash.
    const TUPLEHASH_STATE_TAG: u8 = Self::SP800_185_STATE_TAG_BASE + 3;
    /// The state tag of TupleHashXOF.
    const TUPLEHASHXOF_STATE_TAG: u8 = Self::SP800_185_STATE_TAG_BASE + 4;
    /// The state tag of ParallelHash.
    const PARALLELHASH_STATE_TAG: u8 = Self::SP800_185_STATE_TAG_BASE + 5;
    /// The state tag of ParallelHashXOF.
    const PARALLELHASHXOF_STATE_TAG: u8 = Self::SP800_185_STATE_TAG_BASE + 6;
    /// The state tag of [`CSHAKESqueezer`].
    const CSHAKE_SQUEEZER_STATE_TAG: u8 = Self::SP800_185_STATE_TAG_BASE + 7;
}
/// The parameters for SHAKE128.
#[derive(Clone)]
pub struct SHAKE128Params;
impl Algorithm for SHAKE128Params {
    const ALG_NAME: &'static str = SHAKE128_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_128bit;
}
impl sealed::Sealed for SHAKE128Params {}
impl SHAKEParams for SHAKE128Params {
    const SIZE: KeccakSize = KeccakSize::_128;
    const STATE_TAG: u8 = 5;
    const CSHAKE_ALG_NAME: &'static str = cshake::CSHAKE128_NAME;
    const KMAC_ALG_NAME: &'static str = kmac::KMAC128_NAME;
    const KMACXOF_ALG_NAME: &'static str = kmac::KMACXOF128_NAME;
    const TUPLEHASH_ALG_NAME: &'static str = tuplehash::TUPLEHASH128_NAME;
    const TUPLEHASHXOF_ALG_NAME: &'static str = tuplehash::TUPLEHASHXOF128_NAME;
    const PARALLELHASH_ALG_NAME: &'static str = parallelhash::PARALLELHASH128_NAME;
    const PARALLELHASHXOF_ALG_NAME: &'static str = parallelhash::PARALLELHASHXOF128_NAME;
    const SP800_185_STATE_TAG_BASE: u8 = 7; // 7..=14
}
/// Assigned by NIST in the Computer Security Objects Register: id-shake128 { hashAlgs 11 }
impl AlgorithmOID for SHAKE128 {
    const OID: &'static [u32] = &[2, 16, 840, 1, 101, 3, 4, 2, 11];
    const OID_DER: &'static [u8] =
        &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0b];
}
/// The parameters for SHAKE256.
#[derive(Clone)]
pub struct SHAKE256Params;
impl Algorithm for SHAKE256Params {
    const ALG_NAME: &'static str = SHAKE256_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_256bit;
}
impl sealed::Sealed for SHAKE256Params {}
impl SHAKEParams for SHAKE256Params {
    const SIZE: KeccakSize = KeccakSize::_256;
    const STATE_TAG: u8 = 6;
    const CSHAKE_ALG_NAME: &'static str = cshake::CSHAKE256_NAME;
    const KMAC_ALG_NAME: &'static str = kmac::KMAC256_NAME;
    const KMACXOF_ALG_NAME: &'static str = kmac::KMACXOF256_NAME;
    const TUPLEHASH_ALG_NAME: &'static str = tuplehash::TUPLEHASH256_NAME;
    const TUPLEHASHXOF_ALG_NAME: &'static str = tuplehash::TUPLEHASHXOF256_NAME;
    const PARALLELHASH_ALG_NAME: &'static str = parallelhash::PARALLELHASH256_NAME;
    const PARALLELHASHXOF_ALG_NAME: &'static str = parallelhash::PARALLELHASHXOF256_NAME;
    const SP800_185_STATE_TAG_BASE: u8 = 15; // 15..=22
}
/// Assigned by NIST in the Computer Security Objects Register: id-shake256 { hashAlgs 12 }
impl AlgorithmOID for SHAKE256 {
    const OID: &'static [u32] = &[2, 16, 840, 1, 101, 3, 4, 2, 12];
    const OID_DER: &'static [u8] =
        &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0c];
}

/// SHAKE as a fixed-length digest, for the algorithms that bind a hash's identity and length
/// into what they sign (HashML-DSA, PKCS#1): id-shake128 is 32 bytes and id-shake256 is 64
/// (RFC 8702 Section 3.1: "the output length of SHAKE128 or SHAKE256 as the message digest
/// MUST be 32 or 64 bytes, respectively"), which is also FIPS 204 Algorithm 4's
/// SHAKE128(M, 256). The same lengths as [`Hash::output_len`] on these types; the block
/// length is the sponge rate.
impl<PARAMS: SHAKEParams> HashAlgParams for SHAKEInternal<PARAMS> {
    const OUTPUT_LEN: usize = (PARAMS::SIZE as usize) / 4;
    const BLOCK_LEN: usize = PARAMS::SIZE.rate_bits() / 8;
}

/*** Collision resistance ***/
// SHA-3, and SHAKE as the fixed-length digest above. The SP 800-185 functions (cSHAKE, KMAC,
// TupleHash, ParallelHash) take their parameters and output length at run time and are not given
// the marker.
impl CollisionResistantHash for SHA3_224 {}
impl CollisionResistantHash for SHA3_256 {}
impl CollisionResistantHash for SHA3_384 {}
impl CollisionResistantHash for SHA3_512 {}
impl CollisionResistantHash for SHAKE128 {}
impl CollisionResistantHash for SHAKE256 {}
