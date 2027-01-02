//! Certification path validation and building (RFC 5280 Section 6).
//!
//! A [`CertPath`] is a chain of certificates from a target to the one a trust anchor
//! issued. [`CertPathValidator`] runs the path validation algorithm of Section 6.1 over
//! one, and [`CertPathBuilder`] finds one among certificates it is given and validates it.
//! The inputs follow `java.security.cert`: [`TrustAnchor`], [`PKIXParameters`],
//! [`PKIXBuilderParameters`] and [`X509CertSelector`], with setters as `with_` methods; the
//! result is a [`PKIXCertPathValidatorResult`]. [`CertPath::is_validated`] is true only of
//! the path in such a result.
//!
//! What the validator checks of each certificate, from the trust anchor down:
//!
//! | Check | RFC 5280 | Refusal |
//! |---|---|---|
//! | signature under the issuer's key | 6.1.3 (a) (1) | [`InvalidSignature`], [`AlgorithmConstrained`] |
//! | validity period includes the date | 6.1.3 (a) (2) | [`NotYetValid`], [`Expired`] |
//! | not revoked, by the CRLs given | 6.1.3 (a) (3), 6.3 | [`Revoked`], [`UndeterminedRevocationStatus`] |
//! | issuer is the subject of the one before | 6.1.3 (a) (4) | [`NameChaining`] |
//! | names within the name constraints | 6.1.3 (b), (c) | [`InvalidName`] |
//! | certificate policies, mappings and constraints | 6.1.3 (d) to (f), 6.1.4 (a), (b), (h) to (j), 6.1.5 | [`InvalidPolicy`] |
//! | an issuer is a CA, within the path length | 6.1.4 (k) to (m) | [`NotCACert`], [`PathTooLong`] |
//! | an issuer's key usage has `keyCertSign` | 6.1.4 (n) | [`InvalidKeyUsage`] |
//! | a certificate's ML-DSA, Composite ML-DSA or SLH-DSA key has no key usage for encryption or key agreement | RFC 9881 Section 5, RFC 10073 Section 5.2, RFC 9909 Section 6 | [`KeyUsageNotForKey`] |
//! | a certificate's HSS key has no key usage but for signatures, and `keyCertSign` only in a CA certificate | RFC 9802 Section 6 | [`KeyUsageNotForKey`] |
//! | a certificate's Ed25519 or Ed448 key has no key usage but for signatures, and `keyCertSign` in a CA certificate and no other; an end entity's `keyEncipherment` beside one for signatures is accepted, against the RFC, as OpenSSL's example configuration writes it whatever the key | RFC 9295 Section 3 | [`KeyUsageNotForKey`] |
//! | a certificate's X25519 or X448 key has the key usage `keyAgreement`, and beside it at most one of `encipherOnly` and `decipherOnly` | RFC 9295 Section 3 | [`KeyUsageNotForKey`] |
//! | a certificate's ML-KEM key has the key usage `keyEncipherment` alone | RFC 9935 Section 5 | [`KeyUsageNotForKey`] |
//! | no certificate of the path has a HashML-DSA key | RFC 9881 Section 8.3 | [`AlgorithmConstrained`] |
//! | no unprocessed critical extension | 6.1.4 (o), 6.1.5 (f) | [`UnrecognizedCriticalExtension`] |
//!
//! [`InvalidSignature`]: CertPathReason::InvalidSignature
//! [`AlgorithmConstrained`]: CertPathReason::AlgorithmConstrained
//! [`NotYetValid`]: CertPathReason::NotYetValid
//! [`Expired`]: CertPathReason::Expired
//! [`Revoked`]: CertPathReason::Revoked
//! [`UndeterminedRevocationStatus`]: CertPathReason::UndeterminedRevocationStatus
//! [`NameChaining`]: CertPathReason::NameChaining
//! [`InvalidName`]: CertPathReason::InvalidName
//! [`InvalidPolicy`]: CertPathReason::InvalidPolicy
//! [`NotCACert`]: CertPathReason::NotCACert
//! [`PathTooLong`]: CertPathReason::PathTooLong
//! [`InvalidKeyUsage`]: CertPathReason::InvalidKeyUsage
//! [`KeyUsageNotForKey`]: CertPathReason::KeyUsageNotForKey
//! [`UnrecognizedCriticalExtension`]: CertPathReason::UnrecognizedCriticalExtension
//!
//! Not done here:
//!
//! - Nothing is fetched, and OCSP is not used. Revocation is decided from the CRLs in the
//!   parameters: complete CRLs, delta CRLs applied to them, and indirect CRLs. A CRL's
//!   signer must hold the trust anchor's key or the key of a certificate above the one
//!   checked in its path, or have a certificate among those in the parameters from which
//!   a path to the same trust anchor is built and validated; that path's own CRLs must be
//!   signed by keys in it. A certificate's own key signs a CRL that covers it only where
//!   its issuer named that CRL's issuer in a distribution point. A certificate the CRLs
//!   leave undecided is refused, unless revocation checking is turned off.
//! - A trust anchor's own certificate is not in the path, and the rules about its
//!   key and that key's usage are not applied to it.
//! - A certificate with an HSS key and no key usage extension is accepted. RFC 9802 Section 6
//!   has it that "the certificate key usage extension MUST contain at least one of the
//!   following values", and nothing of a certificate that has no such extension.
//! - Names are compared with ASCII case folding and space compression, not the whole of
//!   the string preparation Section 7.1 asks for: names that differ only in the case of
//!   letters outside ASCII, or in Unicode normalization, do not match.
//! - Name constraints on `otherName`, `x400Address`, `ediPartyName` and `registeredID`
//!   are not processed: a certificate with a name of a form so constrained is refused.
//! - Signature algorithms whose keys inherit parameters from the issuer's (DSA) are not
//!   served, nor is any algorithm [`AnyKeyVerifierProvider`] does not serve.
//! - SM2 signatures (feature `sm2`) are all verified under the one signer's identifier the
//!   verifier policy has, the default one unless it is given another: a path whose issuers
//!   signed under different identifiers does not validate.
//!
//! [`AnyKeyVerifierProvider`]: crate::operator::AnyKeyVerifierProvider
//!
//! # Usage Examples
//!
//! Validating a path a peer sent, target first, under one root:
//!
//! ```no_run
//! use bouncycastle_pkix::certpath::{CertPath, CertPathValidator, PKIXParameters, TrustAnchor};
//! use bouncycastle_pkix::x509::{Certificate, CertificateList, Time};
//!
//! # let (root_der, ca_der, ee_der, crl_ders): (&[u8], &[u8], &[u8], [&[u8]; 2]) = (&[], &[], &[], [&[], &[]]);
//! let root = Certificate::from_der(root_der)?;
//! let certificates = [Certificate::from_der(ee_der)?, Certificate::from_der(ca_der)?];
//! let crls = [CertificateList::from_der(crl_ders[0])?, CertificateList::from_der(crl_ders[1])?];
//!
//! let anchors = [TrustAnchor::from_certificate(&root)];
//! let params = PKIXParameters::new(&anchors, Time::new(2026, 12, 11, 0, 0, 0)?).with_crls(&crls);
//! let cert_path = CertPath::new(&certificates);
//! assert!(!cert_path.is_validated());
//!
//! let result = CertPathValidator::new().validate(&cert_path, &params).expect("a valid path");
//! assert!(result.cert_path().is_validated());
//! let key = result.public_key();
//! # let _ = key;
//! # Ok::<(), bouncycastle_pkix::PKIXError>(())
//! ```
//!
//! Building the path from an unordered collection:
//!
//! ```no_run
//! use bouncycastle_pkix::certpath::{
//!     CertPathBuilder, PKIXBuilderParameters, PKIXParameters, TrustAnchor, X509CertSelector,
//! };
//! use bouncycastle_pkix::x509::{Certificate, Time};
//!
//! # let (root, target, pool): (Certificate<'static>, Certificate<'static>, [Certificate<'static>; 0]) = unimplemented!();
//! let anchors = [TrustAnchor::from_certificate(&root)];
//! let params = PKIXParameters::new(&anchors, Time::new(2026, 12, 11, 0, 0, 0)?)
//!     .with_certificates(&pool)
//!     .with_revocation_enabled(false);
//! let params =
//!     PKIXBuilderParameters::new(params, X509CertSelector::new().with_certificate(&target));
//!
//! let mut storage = [const { None }; 8];
//! let result = CertPathBuilder::new().build(&params, &mut storage).expect("a path");
//! assert!(result.cert_path().is_validated());
//! # Ok::<(), bouncycastle_pkix::PKIXError>(())
//! ```
//!
//! # Memory Usage
//!
//! Nothing here allocates except `CertPathBuilder::build_vec_backed` and
//! `CertPath::from_vec`, which the `alloc` feature adds. On a 64-bit target
//! (`tests/certpath/certpath_sizes.rs` pins these):
//!
//! | Type | Bytes |
//! |---|---|
//! | [`CertPath`] | 32 |
//! | a decoded `Certificate`, one element of a builder's storage | 672 |
//! | [`TrustAnchor`] | 1024 |
//! | [`PKIXParameters`], with the `sm2` feature's signer's identifier | 408 |
//! | [`PKIXParameters`] without it | 392 |
//! | [`PolicyTree`], [`MAX_POLICY_NODES`] nodes of 120 | 7688 |
//! | [`PKIXCertPathValidatorResult`] | 7840 |
//!
//! A validation's state is on the stack, and the policy tree is the bulk of it. The name
//! constraints are not accumulated but read again from the certificates above each one
//! checked. The builder recurses once per certificate of the path it is trying. A CRL
//! signed by a key that is not in the path costs a second validation inside the first,
//! with six certificates of storage for the signer's path.
//!
//! # 🚨 Security Considerations 🚨
//!
//! - **A trust anchor is trusted as given.** Neither its certificate's signature nor its
//!   dates are checked.
//! - **The date is the caller's.** A wrong clock accepts expired certificates and stale
//!   CRLs.
//! - **Revocation is only as good as the CRLs given.** A CRL is used from 15 minutes
//!   before its `thisUpdate`, which allows for its issuer's clock running ahead, until its
//!   `nextUpdate`. As in bc-java, an entry with no reason code, an unknown one or one that
//!   cannot be read, or with unspecified, keyCompromise, cACompromise or aACompromise,
//!   revokes whatever its revocation date,
//!   so a validation at a past date refuses a certificate that was revoked after it; an
//!   entry for another reason revokes from 15 minutes before its date, and one that
//!   removes a certificate from hold does so from its date. An older CRL
//!   that is still within its dates hides a later revocation unless the later CRL is given
//!   too, and
//!   [`with_max_crl_age`](PKIXParameters::with_max_crl_age) bounds how old one may be; a
//!   CRL without a `nextUpdate` is used only under that bound. Turning revocation checking
//!   off accepts revoked certificates.
//! - **Name constraints on host names are compared as text.** A DNS name, a mail
//!   address's host or a URI's that is not plain labels (a trailing period, an empty
//!   label, any character but a letter, digit, hyphen or underscore) is refused where a
//!   constraint of its form applies, and so is a wildcard that is not the whole first
//!   label. Internationalized names are compared in the form the certificate has them.
//! - **A valid path says who holds the key, not what it may be used for.** The target's
//!   key usage and extended key usage are the application's to check, through the target
//!   constraints ([`X509CertSelector`]) or on the certificate.
//! - **Validation costs a signature verification per certificate and per CRL tried**, on
//!   input an attacker may choose, and every CRL of a certificate's issuer is tried. The
//!   policy tree is bounded ([`MAX_POLICY_NODES`]), and so are the comparisons of names
//!   with the subtrees of name constraints and of policies with policy mappings
//!   ([`MAX_COMPARISONS`]), each validation having its own. The builder validates at most 64
//!   candidate paths and tries at most 1024 certificates as the next of a path, and a
//!   validation builds at most 8 paths for CRL signers that are not in its own, each
//!   under those same bounds. The length of a path given to the validator and the number
//!   of certificates and CRLs offered are the caller's to bound.
//! - **[`CertPath::is_validated`] records that a validation succeeded, not under what.**
//!   A path validated for one date, anchor set or policy set is not thereby valid for
//!   another.

mod builder;
mod error;
mod names;
mod params;
mod path;
mod policy;
mod revocation;
mod validator;

pub use builder::CertPathBuilder;
pub use error::{CertPathError, CertPathReason};
pub use params::{PKIXBuilderParameters, PKIXParameters, TrustAnchor, X509CertSelector};
pub use path::CertPath;
pub use policy::{MAX_POLICY_NODES, PolicyNode, PolicyTree};
pub use validator::{
    CertPathValidator, MAX_COMPARISONS, PKIXCertPathBuilderResult, PKIXCertPathValidatorResult,
};
