#![forbid(unsafe_code)]
#![forbid(missing_docs)]
#![no_std]
//! The `bouncycastle` umbrella crate restricted to the crates of the FIPS module boundary, for
//! the approved-mode `bc-rust-fips` in `cli-fips`.
//!
//! The full umbrella crate also re-exports `bouncycastle-hybrid`, `-modexp` and `-pqc`, none of
//! which is in the boundary. Here they do not exist, so a command that names one fails to compile
//! instead of being offered by the approved-mode CLI. The non-approved services inside the
//! boundary's crates (SM2, SM3, SM4, ...) are still here; `cli-fips` leaves their subcommands out
//! by `bc_approved_only`.

pub use bouncycastle_core as core;
pub use bouncycastle_digest as digest;
pub use bouncycastle_ec as ec;
pub use bouncycastle_rng as rng;
pub use bouncycastle_symmetric as symmetric;
