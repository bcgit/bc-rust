//! The Edwards form of curve25519 and curve448 and the EdDSA schemes over them, which the crate
//! re-exports as [`crate::ed25519`] and [`crate::ed448`]. [`crate::x25519`] and [`crate::x448`]
//! share this module's field arithmetic.

mod bits;
pub(crate) mod curve25519;
pub(crate) mod curve448;
pub mod ed25519;
pub mod ed448;
mod nat;
mod wnaf;
