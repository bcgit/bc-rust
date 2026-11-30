//! The EdDSA signature schemes Ed25519 and Ed448, on the Edwards form of curve25519 and curve448.
//! The XDH key agreement schemes on the same curves' Montgomery form are [`crate::x25519`] and
//! [`crate::x448`], which share this module's field arithmetic.
//!
//! # Standards
//!
//! Standardization of the Edwards Curve algorithms is spread across a number of documents:
//! * RFC7748 specifies the core elliptic curves "curve25519" and "curve448", as well as the XDH key exchange algorithms X25519 and X448 built on top of them.
//! * RFC8032 specifies the EdDSA digital signature algorithms, also built on top of curve25519 and curve448.
//! * FIPS 186-5 section 7 specifies the EdDSA digital signature algorithms, essentially re-published from RFC 8032.
//! * NIST SP 800-186 gives an excellent treatment of the mathematics of all the families of elliptic curves used in cryptography, including Edwards curves.
//!
//! Note that NIST SP 800-186 §3.2.2 specifies the curves Curve25519 and Curve448, but its Table 2
//! does not list them for key establishment, and NIST SP 800-56A Rev. 3 does not include XDH
//! (X25519 / X448), so X25519 and X448 are not NIST-approved key agreement schemes.
//!
//! # Usage Examples
//!
//! See the [`ed25519`] and [`ed448`] modules: Ed25519 and Ed25519ph, Ed448 and Ed448ph, with key
//! generation, signing and verification.
//!
//! # Memory Usage
//!
//! Each scheme's module has its own table of key sizes and stack usage.
//!
//! # 🚨 Security Considerations 🚨
//!
//! Each scheme's module carries the considerations for that scheme.

mod bits;
pub(crate) mod curve25519;
pub(crate) mod curve448;
pub mod ed25519;
pub mod ed448;
mod nat;
mod wnaf;
