//! Symmetric algorithms.
//!
//! | Module                     | Contents                                                         |
//! |----------------------------|------------------------------------------------------------------|
//! | [`aes`]                    | The AES block cipher (FIPS 197) and its modes                    |
//! | [`aria`]                   | The ARIA block cipher (RFC 5794) and its modes                   |
//! | [`ascon`]                  | Ascon-AEAD128, Ascon-Hash256, Ascon-XOF128 and Ascon-CXOF128 (NIST SP 800-232) |
//! | [`camellia`]               | The Camellia block cipher (RFC 3713) and its modes               |
//! | [`chacha20`]               | The ChaCha20 stream cipher (RFC 8439)                            |
//! | [`poly1305`]               | The Poly1305 one-time authenticator (RFC 8439)                   |
//! | [`chacha20_poly1305_aead`] | The ChaCha20-Poly1305 AEAD (RFC 8439)                            |
//! | [`kbkdf`]                  | The SP 800-108 key-based KDFs                                    |
//! | [`sm4`]                    | The SM4 block cipher (GB/T 32907-2016) and its modes             |
//! | [`tdes`]                   | Triple DES (SP 800-67r2) and its modes, for legacy data          |
//! | [`tss1`]                   | Shamir's threshold secret sharing (OASIS SAM TSS v1.0)           |
//!
//! The block cipher modules are built from the generic pieces at the crate root:
//!
//! * [`modes`] — block cipher modes of operation (NIST SP 800-38A, SP 800-38C and SP 800-38D).
//! * [`BlockCipherKey`] — the key object the block cipher modules alias: a permutation under a mode,
//!   handing out that mode's workers through the role traits of `bouncycastle_core::symmetric_key`.
//! * [`padding`] — block padding schemes, and the adapters that apply them to a block cipher mode.
//! * [`stream`] — a stream cipher over any keystream, and the helpers shared by stream ciphers that
//!   cannot be built that way.
//!
//! # Usage Examples
//!
//! Each module above has its own, as do [`modes`], [`padding`] and [`stream`].
//!
//! # Memory Usage
//!
//! Each module's docs give its sizes.
//!
//! # 🚨 Security Considerations 🚨
//!
//! Each module's docs carry the considerations for its algorithm.
//!
//! # Features
//!
//! `alloc` gates the one-shots that return a `Vec` (in [`ascon`]) or a `SecretVec` (in [`tss1`])
//! and turns on `bouncycastle-core`'s and `bouncycastle-digest`'s `alloc`; without it the crate
//! needs no allocator. `std`, on by default, implies `alloc` and gates one thing of its own: the
//! `BC_AES_ENGINE` environment variable (see [`aes::set_engine_cap`]).

#![no_std]
// Docs link to the `Vec` and `SecretVec` one-shots, which a build without `alloc` does not have.
#![cfg_attr(not(feature = "alloc"), allow(rustdoc::broken_intra_doc_links))]
// Denied here, forbidden in every module but `asm`, and allowed in the files of `asm` that
// UNSAFE.md lists, so that the compiler holds the rest of the crate to none.
#![deny(unsafe_code)]
#![forbid(missing_docs)]

// The unit tests use it whatever the features.
#[cfg(any(test, feature = "alloc"))]
extern crate alloc;

// For the environment variable that caps the AES engine.
#[cfg(feature = "std")]
extern crate std;

// `tests/common/toy_block_cipher.rs` names `bouncycastle_symmetric::modes::ModeNames`, and is also
// `include!`d by unit tests here, where that path would otherwise not resolve.
#[cfg(test)]
extern crate self as bouncycastle_symmetric;

// The trace is a test's instrument: counters the `asm` module's kernels write on every call. A
// validated module is the code that was validated, without it.
#[cfg(all(bouncycastle_asm_trace, bouncycastle_fips_validated))]
compile_error!(
    "`--cfg bouncycastle_asm_trace` cannot be given with `--cfg bouncycastle_fips_validated`: \
     the kernel-call trace is for tests, and a validated module is built without it"
);

#[forbid(unsafe_code)]
mod framework;
#[forbid(unsafe_code)]
mod service_gate;
pub use framework::{BlockCipherKey, modes, padding, stream};

// The direction markers are `bouncycastle_core::direction`'s, re-exported so that
// `bouncycastle_symmetric::{Encrypting, Decrypting, Direction}` is the path the block cipher
// modules use; the MAC modules take them from `core`, which does not depend on this crate.
pub use bouncycastle_core::direction::{Decrypting, Direction, Encrypting};

#[forbid(unsafe_code)]
pub mod aes;
#[forbid(unsafe_code)]
pub mod aria;
#[forbid(unsafe_code)]
pub mod ascon;
// The one module with `unsafe` code, in the files of it that allow it (UNSAFE.md).
#[cfg(feature = "asm")]
mod asm;
#[forbid(unsafe_code)]
pub mod camellia;
#[forbid(unsafe_code)]
pub mod chacha20;
#[forbid(unsafe_code)]
pub mod chacha20_poly1305_aead;
#[forbid(unsafe_code)]
pub mod kbkdf;
#[forbid(unsafe_code)]
pub mod poly1305;
#[forbid(unsafe_code)]
pub mod prelude;
#[forbid(unsafe_code)]
pub mod sm4;
#[forbid(unsafe_code)]
pub mod tdes;
#[forbid(unsafe_code)]
pub mod tss1;

/// The counts of the `asm` module's x86-64 kernel calls, for
/// `tests/aes_fips_self_test_kernels_tests.rs`. It exists only in a build with
/// `--cfg bouncycastle_asm_trace`, which a build with `--cfg bouncycastle_fips_validated`
/// refuses, and reads counters: it reaches no kernel and no CPU proof.
#[cfg(all(
    bouncycastle_asm_trace,
    feature = "asm",
    target_arch = "x86_64",
    not(target_env = "sgx")
))]
#[doc(hidden)]
#[forbid(unsafe_code)]
pub mod asm_trace {
    pub use crate::asm::x86_64::trace::{Kernel, Step, calls, lengths, steps};
}
