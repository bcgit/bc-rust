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
//! `fips`, off by default and for `bouncycastle-fips` to turn on, puts RSA signatures, key
//! generation, RSAES-OAEP and RSASVE behind the FIPS 140-3 RSA self-test, with a pair-wise
//! consistency test on every generated key pair, and every other service of the crate behind the
//! module-wide gate of the FIPS 140-3 module; see [the `rsa` module's "The `fips`
//! feature"](rsa#the-fips-feature).

#![no_std]
#![forbid(unsafe_code)]
#![forbid(missing_docs)]

// `rsa::ct_harness` hands the private-key engine out below the gates, for a test's program. A
// validated module is the code that was validated, without it.
#[cfg(all(bouncycastle_rsa_ct_harness, bouncycastle_fips_validated))]
compile_error!(
    "`--cfg bouncycastle_rsa_ct_harness` cannot be given with `--cfg \
     bouncycastle_fips_validated`: `rsa::ct_harness` is for the constant-time check, and a \
     validated module is built without it"
);

pub mod prelude;
pub mod rsa;
