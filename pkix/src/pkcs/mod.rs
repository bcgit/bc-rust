//! The PKCS structures: PKCS #8's [`PrivateKeyInfo`], the wrapper a private key of any
//! algorithm is stored and exchanged in (RFC 5958, which renames it `OneAsymmetricKey`), its
//! encryption under a password, [`EncryptedPrivateKeyInfo`], and
//! PKCS #10's [`CertificationRequest`] (RFC 2986), made with
//! [`CertificationRequestBuilder`].
//!
//! The private key inside a `PrivateKeyInfo` is the algorithm's own encoding: an RSA key is
//! an `RSAPrivateKey` (RFC 8017), an EC key an `ECPrivateKey` (RFC 5915). [`algorithms`]
//! reads it for the key types that implement
//! [`PKCS8PrivateKey`](algorithms::PKCS8PrivateKey) and writes it for those that implement
//! [`ExportablePrivateKey`](algorithms::ExportablePrivateKey).

pub mod algorithms;
mod attributes;
mod certification_request;
mod private_key_info;

pub use attributes::AttributesBuilder;
pub use certification_request::{
    CertificationRequest, CertificationRequestBuilder, CertificationRequestInfo,
    ID_EXTENSION_REQUEST, extension_request_attribute,
};
pub use private_key_info::{EncryptedPrivateKeyInfo, PrivateKeyInfo};
