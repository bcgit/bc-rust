//! Constructions that combine primitives from more than one family.
//!
//! "Hybrid" is meant in both of its established senses: hybrid public-key encryption, a KEM
//! with a symmetric cipher, which is HPKE's own name (RFC 9180, "Hybrid Public Key
//! Encryption"), and post-quantum/traditional hybrids. Its members are HPKE, as the module
//! [`hpke`], the X25519MLKEM768 key exchange of TLS 1.3, as [`x25519mlkem768`], and the
//! Composite ML-DSA signatures of RFC 10073, as [`mldsa_composite`].
//!
//! # Usage Examples
//!
//! See [the `hpke` module's](hpke#usage-examples),
//! [the `x25519mlkem768` module's](x25519mlkem768#usage-examples) and
//! [the `mldsa_composite` module's](mldsa_composite#usage-examples).
//!
//! # Memory Usage
//!
//! See [the `hpke` module's table](hpke#memory-usage) and
//! [the `mldsa_composite` module's](mldsa_composite#memory-usage).
//!
//! # 🚨 Security Considerations 🚨
//!
//! Each construction has its own; see [the `hpke` module's](hpke#-security-considerations-) and
//! [the `mldsa_composite` module's](mldsa_composite#-security-considerations-).
//!
//! # Features
//!
//! `alloc`, and `std`, which is on by default and implies it, turn on the features of those names
//! in `bouncycastle-core`, `bouncycastle-digest`, `bouncycastle-symmetric`, `bouncycastle-ec`,
//! `bouncycastle-modexp` and `bouncycastle-pqc`:
//! the allocating one-shots and `_boxed` finals of the core traits. Of its own, `alloc` adds the
//! `Vec`-returning forms of HPKE's seal and open and of Composite ML-DSA's signing and encoding;
//! without it the crate needs no allocator.

#![no_std]
#![forbid(unsafe_code)]
#![forbid(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;

pub mod hpke;
mod key_id;
pub mod mldsa_composite;
pub mod prelude;
pub mod x25519mlkem768;
