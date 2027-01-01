//! X.509 v3 certificates (RFC 5280 Section 4) on [`crate::asn1`]: decoding, building and
//! encoding, with the certificate, CRL and CRL entry extensions of RFC 5280 Sections 4.2, 5.2 and
//! 5.3 typed
//! and every other extension available as its raw DER. Signing and verifying go through `core`'s signature
//! roles, generic over the key ([`signature`]), with the workspace's algorithms bound to their
//! identifiers in [`algorithms`] behind the `ecdsa`, `lms`, `mldsa`, `rsa` and `slhdsa` features.
//! Certificate revocation lists (Section 5) are [`CertificateList`], built with [`CRLBuilder`];
//! checking a certificate against one is the caller's.
//!
//! Nothing allocates: a decoded [`Certificate`] borrows the DER it was read from, and a
//! certificate being built is written into buffers the caller owns. The distinguished names
//! and the extension list are read lazily, so a certificate decodes in one pass and its
//! pieces are decoded as they are asked for. What is not asked for is never decoded as its
//! type; under DER the encoding of the signed part is checked throughout as it is read
//! ([`WithRaw`](crate::asn1::WithRaw)).
//!
//! # Usage Examples
//!
//! Decoding a certificate and reading two typed extensions:
//!
//! ```
//! use bouncycastle_pkix::x509::{Certificate, KeyUsage, oid};
//! # use bouncycastle_pkix::x509::*;
//! # use bouncycastle_pkix::asn1::{BitString, Int};
//! # let mut scratch = [0u8; 256]; let mut rdn_scratch = [0u8; 64];
//! # let (cert_der, _) = {
//! #     let name = NameBuilder::new(&mut rdn_scratch).with_common_name("Example CA").finish()?;
//! #     let mut ext_scratch = [0u8; 64];
//! #     let extensions = ExtensionsBuilder::new(&mut ext_scratch)
//! #         .with_basic_constraints(true, BasicConstraints::ca_with_path_len(0))
//! #         .with_key_usage(true, KeyUsage::keyCertSign)
//! #         .finish()?;
//! #     let tbs = TBSCertificate {
//! #         version: Version::V3,
//! #         serial_number: Int::new(&[1])?,
//! #         signature: AlgorithmIdentifier::new(oid::ID_AT_COMMON_NAME),
//! #         issuer: name.clone(),
//! #         validity: Validity { not_before: Time::new(2026, 1, 1, 0, 0, 0)?, not_after: Time::new(2036, 1, 1, 0, 0, 0)? },
//! #         subject: name,
//! #         subject_public_key_info: SubjectPublicKeyInfo { algorithm: AlgorithmIdentifier::new(oid::ID_AT_COMMON_NAME), subject_public_key: BitString::new(0, &[0xAA])? },
//! #         issuer_unique_id: None,
//! #         subject_unique_id: None,
//! #         extensions: Some(extensions),
//! #     };
//! #     let cert = Certificate::new(tbs, AlgorithmIdentifier::new(oid::ID_AT_COMMON_NAME), BitString::new(0, &[0xBB])?);
//! #     let n = cert.encode_out(&mut scratch)?;
//! #     (&scratch[..n], n)
//! # };
//! let cert = Certificate::from_der(cert_der)?;
//! let extensions = cert.extensions().expect("a v3 certificate with extensions");
//! let bc = extensions.basic_constraints()?.expect("a CA certificate");
//! assert!(bc.is_ca() && bc.path_len_constraint() == Some(0));
//! let ku = extensions.key_usage()?.expect("key usage present");
//! assert!(ku.has(KeyUsage::keyCertSign) && !ku.has(KeyUsage::digitalSignature));
//! // Anything critical this code does not handle means the certificate must be rejected.
//! let known = [oid::ID_CE_BASIC_CONSTRAINTS, oid::ID_CE_KEY_USAGE];
//! assert!(extensions.unrecognized_critical(&known)?.is_none());
//! # Ok::<(), bouncycastle_pkix::PKIXError>(())
//! ```
//!
//! Building a certificate: the names and extensions are encoded into scratch the caller
//! owns, the `TBSCertificate` is assembled from them, encoded and signed, and the
//! `Certificate` is written out. [`sign_tbs_certificate_out`] does the last three steps with a
//! [`ContentSigner`], [`KeySigner`] over a key from the workspace or the caller's own over a
//! key held elsewhere, and [`Certificate::verify_signature`] checks the result; here the
//! signature is a placeholder:
//!
//! ```
//! use bouncycastle_pkix::asn1::{BitString, Int};
//! use bouncycastle_pkix::x509::*;
//!
//! let mut name_scratch = [0u8; 64];
//! let name = NameBuilder::new(&mut name_scratch).with_common_name("Example CA").finish()?;
//!
//! let mut extensions_scratch = [0u8; 64];
//! let extensions = ExtensionsBuilder::new(&mut extensions_scratch)
//!     .with_basic_constraints(true, BasicConstraints::ca())
//!     .with_key_usage(true, KeyUsage::keyCertSign | KeyUsage::cRLSign)
//!     .finish()?;
//!
//! let algorithm = AlgorithmIdentifier::new(oid::ID_AT_COMMON_NAME); // the signature algorithm's OID
//! let tbs = TBSCertificate::new(
//!     Int::new(&[0x01, 0x02])?,
//!     algorithm.clone(),
//!     name.clone(),
//!     Validity::new(Time::new(2026, 1, 1, 0, 0, 0)?, Time::new(2036, 1, 1, 0, 0, 0)?),
//!     name,
//!     SubjectPublicKeyInfo {
//!         algorithm: AlgorithmIdentifier::new(oid::ID_AT_COMMON_NAME),
//!         subject_public_key: BitString::new(0, &[0xAA; 32])?,
//!     },
//! )
//! .with_extensions(extensions);
//!
//! let mut tbs_der = [0u8; 512];
//! let tbs_len = tbs.encode_out(&mut tbs_der)?; // these bytes are what gets signed
//! let signature = [0xBBu8; 64];
//! let certificate = Certificate::new(tbs, algorithm, BitString::new(0, &signature)?);
//! let mut cert_der = [0u8; 1024];
//! let cert_len = certificate.encode_out(&mut cert_der)?;
//! assert_eq!(Certificate::from_der(&cert_der[..cert_len])?.tbs_raw(), &tbs_der[..tbs_len]);
//! # Ok::<(), bouncycastle_pkix::PKIXError>(())
//! ```
//!
//! # Memory Usage
//!
//! Nothing allocates. Sizes on a 64-bit target:
//!
//! | Type | Bytes |
//! | --- | --- |
//! | `Certificate` | 672 |
//! | `TBSCertificate` | 544 |
//! | `SubjectPublicKeyInfo` | 112 |
//! | `AlgorithmIdentifier` | 88 |
//! | `Name`, `Extensions` | 80 |
//! | `Extension` | 40 |
//! | `Validity` | 32 |
//! | `KeyUsage` | 24 |
//! | `BasicConstraints` | 12 |
//!
//! A `Name` or `Extensions` is a reader over its bytes, so its size does not grow with the
//! certificate. Decoding runs the `asn1` module's `SliceReader` (72 bytes) per nesting level;
//! the peak stack figures for decoding, verifying and signing are the stack harness's and
//! are filled in when it lands.
//!
//! # 🚨 Security Considerations 🚨
//!
//! Decoding a certificate establishes nothing about it. It is not verified, not checked
//! against the time, not chained to a trust anchor, and its names are not compared with
//! anything: that is certification path validation (RFC 5280 Section 6), which this module
//! does not do. [`Certificate::verify_signature`] checks one signature with a verifier from
//! a [`ContentVerifierProvider`] the caller built over a key it already trusts, and only
//! that: it does not read the key out of the certificate, because a self-signature proves
//! nothing by itself.
//!
//! A critical extension the application does not recognize means the certificate "MUST" be
//! rejected (Section 4.2); [`Extensions::unrecognized_critical`] finds it, and the
//! application decides. The typed extensions are read on demand: a certificate whose
//! basicConstraints is malformed decodes, and the error surfaces from
//! [`Extensions::basic_constraints`].
//!
//! Decoding is strict DER by default. [`Certificate::from_ber_with`] takes the `asn1` module's
//! tolerances for known deviations; the application decides which it accepts, and the
//! deviation is then recorded on the reader, not hidden.
//!
//! A certificate's serial number is whatever the CA put there, including zero or a negative
//! value from a non-conforming CA (Section 4.1.2.2);
//! [`TBSCertificate::serial_number_is_conforming`] says which.
//!
//! [`ContentSigner`]: crate::operator::ContentSigner
//! [`KeySigner`]: crate::operator::KeySigner
//! [`ContentVerifierProvider`]: crate::operator::ContentVerifierProvider

pub mod algorithms;
mod attribute;
mod certificate;
mod crl;
mod crl_entry;
mod distribution_point;
mod extensions;
mod general_name;
mod info_access;
mod key_identifier;
mod name;
mod name_constraints;
#[cfg(any(
    feature = "pbe",
    feature = "ecdsa",
    feature = "lms",
    feature = "mldsa",
    feature = "rsa",
    feature = "slhdsa"
))]
pub(crate) mod name_match;
pub mod oid;
mod policies;
mod server_identity;
pub mod signature;

pub use attribute::{Attribute, SubjectDirectoryAttributes};
pub use certificate::{
    AlgorithmIdentifier, AlgorithmParameters, Certificate, SubjectPublicKeyInfo, TBSCertificate,
    Time, Validity, Version,
};
pub use crl::{CRLBuilder, CertificateList, RevokedCertificate, TBSCertList};
pub use crl_entry::{CRLReason, InvalidityDate};
pub use distribution_point::{
    CRLDistributionPoints, DistributionPoint, DistributionPointName, IssuingDistributionPoint,
    ReasonFlags,
};
pub use extensions::{
    BasicConstraints, CRLNumber, ExtendedKeyUsage, Extension, Extensions, ExtensionsBuilder,
    KeyUsage, MAX_EXTENSIONS,
};
pub use general_name::{AnotherName, DirectoryString, EDIPartyName, GeneralName, GeneralNames};
pub use info_access::{AccessDescription, AuthorityInfoAccess, SubjectInfoAccess};
pub use key_identifier::AuthorityKeyIdentifier;
pub use name::{
    AttributeTypeAndValue, AttributeValue, MAX_RDN_ATTRIBUTES, MAX_RDNS, Name, NameBuilder,
    RelativeDistinguishedName, sort_attributes,
};
pub use name_constraints::{GeneralSubtree, GeneralSubtrees, NameConstraints};
pub use policies::{
    CertificatePolicies, DisplayText, NoticeReference, PolicyConstraints, PolicyInformation,
    PolicyMapping, PolicyMappings, PolicyQualifierInfo, UserNotice,
};
pub use server_identity::{DNSName, ServerName};
pub use signature::{CertificateBuilder, SerialNumber, sign_tbs_certificate_out};
