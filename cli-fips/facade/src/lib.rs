#![forbid(unsafe_code)]
#![forbid(missing_docs)]
#![no_std]
//! The `bouncycastle` umbrella crate restricted to the crates of the FIPS module boundary, for
//! the approved-mode `bc-rust-fips` in `cli-fips`.
//!
//! The full umbrella crate also re-exports `bouncycastle-hybrid`, which is in the boundary with
//! no approved algorithm (X25519MLKEM768 is an allowed one, which `bc-rust-fips` does not offer),
//! `-modexp`, which is in it for RSA, which `bc-rust-fips` does not offer yet, and all of
//! `bouncycastle-pqc`. Here the first two do not exist, and of
//! the third [`pqc`] has ML-KEM, ML-DSA and SLH-DSA without the three `pqc::*::hazmat` paths, and
//! LMS and HSS verification, which no command of `bc-rust-fips` offers yet, so
//! a command that names anything else of those crates fails to compile instead of being offered
//! by the approved-mode CLI.
//!
//! That is all this crate removes. The other crates of the boundary are re-exported whole, with
//! their non-approved services (SM2, SM3, SM4, ...) and with `core::hazmat`, which the commands
//! use: `AnyStrength` and `FixedSeedRNG` are there, and any hash or `RNG` can be given to the
//! generic methods. So this crate does not by itself keep a pre-hash weaker than the parameter
//! set, or a caller's RNG, out of a program built over it; for `bc-rust-fips` that is done by
//! `bc_approved_only` on its subcommands and options, the test of its offered surface, and
//! review.
//!
//! What is not here does not resolve:
//!
//! ```compile_fail,E0432
//! use bouncycastle_approved_facade::hybrid;
//! ```
//! ```compile_fail,E0432
//! use bouncycastle_approved_facade::modexp;
//! ```
//! ```compile_fail,E0432
//! use bouncycastle_approved_facade::pqc::frodokem;
//! ```
//! ```compile_fail,E0432
//! use bouncycastle_approved_facade::pqc::frodokem_lowmemory;
//! ```
//! ```compile_fail,E0432
//! use bouncycastle_approved_facade::pqc::mlkem_lowmemory;
//! ```
//! ```compile_fail,E0432
//! use bouncycastle_approved_facade::pqc::mldsa_lowmemory;
//! ```
//! ```compile_fail,E0603
//! use bouncycastle_approved_facade::pqc::mlkem::hazmat;
//! ```
//! ```compile_fail,E0603
//! use bouncycastle_approved_facade::pqc::mldsa::hazmat;
//! ```
//! ```compile_fail,E0603
//! use bouncycastle_approved_facade::pqc::slhdsa::hazmat;
//! ```
//!
//! and beside each of those, what is here does:
//!
//! ```
//! use bouncycastle_approved_facade::pqc::lms::{HSSPublicKey, LMSPublicKey};
//! use bouncycastle_approved_facade::pqc::mldsa::{HashMLDSA, MLDSA44, MuBuilder};
//! use bouncycastle_approved_facade::pqc::mlkem::{MLKEM512, MLKEM512_HKDF_SHA256};
//! use bouncycastle_approved_facade::pqc::slhdsa::{HashSLHDSA, SLHDSA_SHA2_128f};
//! use bouncycastle_approved_facade::{core, digest, ec, rng, symmetric};
//! ```

pub use bouncycastle_core as core;
pub use bouncycastle_digest as digest;
pub use bouncycastle_ec as ec;
pub use bouncycastle_rng as rng;
pub use bouncycastle_symmetric as symmetric;

/// `bouncycastle-pqc`'s algorithms with a FIPS 140-3 self-test, in the forms the CLI uses: ML-KEM
/// (FIPS 203), ML-DSA (FIPS 204) and SLH-DSA (FIPS 205); and LMS and HSS verification (SP
/// 800-208), which no command uses yet. The low-memory forms are not here, nor FrodoKEM, a
/// non-approved service of the module.
///
/// Each module is the crate's own without its `hazmat` path (encapsulation with the caller's
/// randomness, its re-export of `AnyStrength`, SLH-DSA's internal functions): a private module of
/// that name shadows the one the glob would bring in. LMS's module has no such path, and is the
/// crate's whole. `core::hazmat` is not shadowed; see the crate's docs.
pub mod pqc {
    /// ML-KEM, and its pairings with HKDF.
    pub mod mlkem {
        // The shadowing is the point.
        #[allow(hidden_glob_reexports)]
        mod hazmat {}
        pub use bouncycastle_pqc::mlkem::*;
    }
    /// ML-DSA and HashML-DSA.
    pub mod mldsa {
        // The shadowing is the point.
        #[allow(hidden_glob_reexports)]
        mod hazmat {}
        pub use bouncycastle_pqc::mldsa::*;
    }
    /// LMS and HSS signature verification.
    pub mod lms {
        pub use bouncycastle_pqc::lms::*;
    }
    /// SLH-DSA and HashSLH-DSA.
    pub mod slhdsa {
        // The shadowing is the point.
        #[allow(hidden_glob_reexports)]
        mod hazmat {}
        pub use bouncycastle_pqc::slhdsa::*;
    }
}
