//! The post-quantum algorithms: ML-DSA signatures as per FIPS 204, ML-KEM key encapsulation as per
//! FIPS 203 and FrodoKEM key encapsulation, each in a standard and a low-memory form, SLH-DSA
//! signatures as per FIPS 205, and the verification of LMS and HSS signatures as per RFC 8554
//! and SP 800-208.
//!
//! | Algorithm | Standard     | Low-memory             |
//! |-----------|--------------|------------------------|
//! | ML-DSA    | [`mldsa`]    | [`mldsa_lowmemory`]    |
//! | ML-KEM    | [`mlkem`]    | [`mlkem_lowmemory`]    |
//! | FrodoKEM  | [`frodokem`] | [`frodokem_lowmemory`] |
//! | SLH-DSA   | [`slhdsa`]   |                        |
//! | LMS, HSS  | [`lms`]      |                        |
//!
//! Use the standard module unless peak stack is the constraint. The low-memory module of an
//! algorithm keeps the standard one's algorithm and trait names and interoperates with it, holds
//! its private key as the seed, and runs in less stack at a cost in throughput; its docs give the
//! figures for both forms side by side.
//!
//! [`mldsa_common`] and [`mlkem_common`] hold what the forms of an algorithm share, and a
//! crate-private module does so for FrodoKEM. They are not an API for callers: what a caller names
//! from them, the forms re-export.
//!
//! # Usage Examples
//!
//! Each of the eight modules above has its own.
//!
//! # Memory Usage
//!
//! The key sizes and the peak stack of each operation are tabulated in each module's docs.
//!
//! # 🚨 Security Considerations 🚨
//!
//! Each module's docs carry the considerations for its algorithm: what a seed and a signing or
//! encapsulation randomness must be, and which items are `hazmat`.
//!
//! # Features
//!
//! `alloc`, and `std`, which is on by default and implies it, turn on the features of those names
//! in `bouncycastle-core`, `bouncycastle-digest` and `bouncycastle-symmetric`: the allocating
//! one-shots and `_boxed` finals of the core traits. `alloc` also turns on the crate's one item of its own that allocates, FrodoKEM's expanded keys, which
//! hold the public matrix on the heap. Without either the crate needs no allocator.
//!
//! `fips`, off by default and for `bouncycastle-fips` to turn on, adds the FIPS 140-3 self-tests
//! and pair-wise consistency tests of SLH-DSA and of ML-KEM and ML-DSA in each of their two
//! forms, and the self-test of LMS and HSS verification, and gates their services on them; see
//! "The `fips` feature" in [`slhdsa`], [`lms`], [`mlkem`],
//! [`mlkem_lowmemory`], [`mldsa`] and [`mldsa_lowmemory`]. It is a self-test, not a validated
//! module. FrodoKEM, which is not an approved algorithm, has no self-test: its services pass
//! the module-wide gate; see "The `fips` feature" in [`frodokem`].

#![no_std]
#![forbid(unsafe_code)]
#![forbid(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;

pub mod frodokem;
pub(crate) mod frodokem_common;
pub mod frodokem_lowmemory;
mod key_format;
mod key_id;
pub mod lms;
pub mod mldsa;
pub mod mldsa_common;
pub mod mldsa_lowmemory;
pub mod mlkem;
pub mod mlkem_common;
pub mod mlkem_lowmemory;
pub mod prelude;
#[cfg(feature = "fips")]
mod public_key_gate;
pub mod slhdsa;

pub use key_format::PreferredKeyFormat;
