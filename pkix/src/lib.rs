//! ASN.1 and the public-key infrastructure formats built on it: [`asn1`], a BER and DER
//! library that needs no allocator; [`x509`], X.509 v3 certificates (RFC 5280); [`cms`], the
//! Cryptographic Message Syntax's signed-data (RFC 5652); [`pkcs`], PKCS #8's private key
//! wrapper (RFC 5958); [`tsp`], the Time-Stamp Protocol (RFC 3161); [`pem`], their textual
//! encoding (RFC 7468); and [`operator`], the
//! signers, verifiers and ciphers they are made and checked with. Each module's documentation has its own usage, with the workspace's
//! signature algorithms bound to their identifiers behind the `ecdsa`, `mldsa` and `rsa`
//! features.

#![no_std]
#![forbid(unsafe_code)]
#![forbid(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

// The derive macro names this crate by its path, here as anywhere.
extern crate self as bouncycastle_pkix;

mod error;
mod scratch;

pub mod asn1;
pub mod cms;
pub mod operator;
pub mod pem;
pub mod pkcs;
pub mod tsp;
pub mod x509;

pub use error::PkixError;
