//! ASN.1 and the public-key infrastructure formats built on it: [`asn1`], a BER and DER library
//! that needs no allocator; [`x509`], X.509 v3 certificates (RFC 5280); `certpath`, the
//! validation and building of certification paths (RFC 5280 Section 6), with any of the
//! signature features; [`cms`], the
//! Cryptographic Message Syntax's signed-data, enveloped-data and authenticated-data
//! (RFC 5652) and authenticated-enveloped-data (RFC 5083); [`pkcs`], PKCS #8's private key
//! wrapper (RFC 5958); `pkcs12`, PKCS #12 key stores (RFC 7292), with the `pbe` feature;
//! `bcfks`, Bouncy Castle's BCFKS key stores, read and written, with the `bcfks` feature;
//! [`tsp`], the Time-Stamp Protocol (RFC 3161); [`crmf`], the Certificate Request Message
//! Format (RFC 4211); [`cmp`], the Certificate Management Protocol (RFC 9810) and its
//! lightweight profile (RFC 9483); [`cmc`], Certificate Management over CMS
//! (RFC 10002); `ers`, the Evidence Record Syntax (RFC 4998), with the
//! `digest` feature; [`pem`], their textual encoding (RFC 7468); and [`operator`], the signers,
//! verifiers and ciphers they are made and checked with. Each module's documentation has its
//! own usage, with the workspace's signature algorithms bound to their identifiers behind the
//! `ecdsa`, `lms`, `mldsa`, `rsa` and `slhdsa` features.
//!
//! A type that is a structure of one of these formats has, as a rule, that structure's fields,
//! public and under its names: `certificate.signature_algorithm` is the `signatureAlgorithm`
//! of a `Certificate`. A method is something the fields do not say as they stand: a value
//! read through to ([`Certificate::subject`](x509::Certificate::subject)), an attribute or an
//! extension found and decoded, a check.

#![no_std]
#![forbid(unsafe_code)]
#![forbid(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

// The derive macro names this crate by its path, here as anywhere.
extern crate self as bouncycastle_pkix;

#[cfg(feature = "digest")]
mod any_digest;
mod error;
mod scratch;

pub mod asn1;
#[cfg(feature = "bcfks")]
pub mod bcfks;
#[cfg(any(
    feature = "ecdsa",
    feature = "lms",
    feature = "mldsa",
    feature = "rsa",
    feature = "slhdsa"
))]
pub mod certpath;
pub mod cmc;
pub mod cmp;
pub mod cms;
pub mod crmf;
#[cfg(feature = "digest")]
pub mod ers;
pub mod operator;
pub mod pem;
pub mod pkcs;
#[cfg(feature = "pbe")]
pub mod pkcs12;
pub mod tsp;
pub mod x509;

pub use error::PKIXError;
