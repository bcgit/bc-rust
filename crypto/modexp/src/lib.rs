//! Public-key algorithms built on modular exponentiation over the integers.
//!
//! The members share the fixed-width multi-precision arithmetic, prime generation and the rule
//! that strength follows the size of the modulus. RSA, as the module [`rsa`], is the crate's one
//! member today.
//!
//! # Usage Examples
//!
//! See [the `rsa` module's](rsa#usage-examples).
//!
//! # Memory Usage
//!
//! See [the `rsa` module's table](rsa#memory-usage).
//!
//! # 🚨 Security Considerations 🚨
//!
//! Each algorithm has its own; see [the `rsa` module's](rsa#-security-considerations-).
//!
//! # Features
//!
//! `alloc`, and `std`, which is on by default and implies it, turn on the features of those names
//! in `bouncycastle-core` and `bouncycastle-digest`: the allocating one-shots and `_boxed` finals
//! of the core traits. The crate has nothing of its own behind either, and without them needs no
//! allocator.
//!
//! `fips`, off by default and for `bouncycastle-fips` to turn on, puts every service of the crate
//! behind the module-wide gate of the FIPS 140-3 module; see [the `rsa` module's "The `fips`
//! feature"](rsa#the-fips-feature). RSA has no self-test in the module yet and is not an approved
//! service of it.

#![no_std]
#![forbid(unsafe_code)]
#![forbid(missing_docs)]

pub mod prelude;
pub mod rsa;
