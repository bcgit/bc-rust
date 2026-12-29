//! This crate defines the core traits and types used by the rest of the bc-rust.test library.
//!
//! # Features
//!
//! * `alloc` gates everything that needs a heap: the one-shots that return a `Vec`, a `String`
//!   or a `SecretVec`, and the `_boxed` finals of the worker traits, which finish a worker held
//!   as `Box<dyn ..>`.
//! * `std`, on by default, implies `alloc`. The one thing the crate uses from `std` is
//!   `std::thread::yield_now`, in the `fips` module's wait on a self-test that another thread is
//!   running; without `std` that wait spins.
//! * `fips`, off by default, adds the `fips` module -- the FIPS 140-3 self-test status types,
//!   the cell an algorithm crate runs its known-answer test through, and the process-wide module
//!   error state every self-tested algorithm's gate reads -- and `HashError::SelfTestNotPassed`,
//!   `SymmetricCipherError::SelfTestNotPassed`, `MACError::SelfTestNotPassed`,
//!   `KDFError::SelfTestNotPassed`, `SignatureError::SelfTestNotPassed`,
//!   `KeyAgreementError::SelfTestNotPassed`, `KEMError::SelfTestNotPassed`,
//!   `KeyTransportError::SelfTestNotPassed`,
//!   `PublicKeyEncryptionError::SelfTestNotPassed` and `RNGError::SelfTestNotPassed`.
//!   `bouncycastle-fips` turns it on.
//!
//! With neither `std` nor `alloc` (`default-features = false`) the crate links no allocator and
//! keeps everything that writes into a caller's buffer.

#![no_std]
#![forbid(unsafe_code)]
#![forbid(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
// Only the `fips` module uses it, to yield while it waits on another thread's self-test.
#[cfg(all(feature = "std", feature = "fips"))]
extern crate std;

pub mod agreement_key;
// Its docs link to the allocating one-shots, which a build without `alloc` does not have.
#[cfg_attr(not(feature = "alloc"), allow(rustdoc::broken_intra_doc_links))]
pub mod base64;
pub mod direction;
pub mod errors;
#[cfg(feature = "fips")]
pub mod fips;
pub mod hazmat;
// Its docs link to the allocating one-shots, which a build without `alloc` does not have.
#[cfg_attr(not(feature = "alloc"), allow(rustdoc::broken_intra_doc_links))]
pub mod hex;
pub mod kdf_params;
pub mod kem_key;
pub mod key_id;
pub mod key_material;
pub mod key_transport_key;
pub mod prelude;
mod provided;
pub mod security_strength;
pub mod signature_key;
pub mod symmetric_key;
// Its docs link to the allocating one-shots, which a build without `alloc` does not have.
#[cfg_attr(not(feature = "alloc"), allow(rustdoc::broken_intra_doc_links))]
pub mod traits;
