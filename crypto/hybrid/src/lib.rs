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
//!
//! `fips`, off by default and for `bouncycastle-fips` to turn on, puts the three modules behind the
//! module-wide gate of the FIPS 140-3 module, and turns on the features of that name in the crates
//! they are built from. X25519MLKEM768, Composite ML-DSA and HPKE have no self-test of their own,
//! and Composite ML-DSA and HPKE are not approved services of the module. X25519MLKEM768 is
//! allowed and not an approved algorithm: see
//! [its module](x25519mlkem768#in-the-fips-140-3-module). With the feature:
//!
//! - **The gate** refuses in the module's error state and, in a program built with
//!   `--cfg bouncycastle_fips_integrity`, until the software integrity test has passed. It is asked
//!   first by a key pair's generation, a key's decoding, a private key's `pub_key` and encoding, the
//!   making of an encapsulator, a decapsulator, a signer, a verifier or a pre-hasher, every one-shot
//!   and `_ph` form, and every HPKE setup. The gates of the algorithms underneath, which wait for
//!   their own self-tests, come after it.
//! - **X25519MLKEM768 waits for ML-KEM's self-test** too, as a whole and ahead of anything drawn, in
//!   all of those but the decoding of a public key. The first use runs it.
//! - **What was made before a failure** checks for the error state at each later step: an
//!   encapsulator's `encaps` and a decapsulator's `decaps`, a signer's, a verifier's and a
//!   pre-hasher's update and final, and an HPKE context's seal, open and export.
//! - **A refusal** is a `SelfTestNotPassed` wherever there is a `Result` to carry it (a key's
//!   decoding says it in its message), with the output zeroized. A private composite key's `encode`
//!   and `encode_out`, a pre-hasher's `new`, every `do_update` and HPKE's `export` and `export_out`
//!   have none, and panic.
//! - **Not gated**: a public key's encoding; a key's copy, comparison and `Debug`; a key that holds
//!   nothing; and HPKE's parameters and [`PSK`](hpke::PSK), which are held and not yet used.

#![no_std]
#![forbid(unsafe_code)]
#![forbid(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;

pub mod hpke;
mod key_id;
pub mod mldsa_composite;
pub mod prelude;
mod service_gate;
pub mod x25519mlkem768;
