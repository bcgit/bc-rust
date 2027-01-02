//! The module's error type.

use crate::PKIXError;
use crate::x509::CRLReason;

/// Why a certification path was not validated or built, and for which certificate.
#[derive(PartialEq, Eq, Debug)]
pub struct CertPathError {
    reason: CertPathReason,
    index: Option<usize>,
}

impl CertPathError {
    pub(in crate::certpath) const fn new(reason: CertPathReason) -> Self {
        CertPathError { reason, index: None }
    }

    pub(in crate::certpath) const fn at(reason: CertPathReason, index: usize) -> Self {
        CertPathError { reason, index: Some(index) }
    }

    /// The reason.
    pub const fn reason(&self) -> &CertPathReason {
        &self.reason
    }

    /// The index in the [`CertPath`](crate::certpath::CertPath) of the certificate the
    /// reason is about, the target being 0; `None` when it is about no one certificate.
    pub const fn index(&self) -> Option<usize> {
        self.index
    }
}

/// The reasons of a [`CertPathError`].
#[derive(PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum CertPathReason {
    /// A certificate, one of its extensions or a key did not decode, or an operator refused
    /// for a reason that is none of the others.
    Malformed(PKIXError),
    /// The path has no certificates.
    EmptyPath,
    /// A certificate is in the path twice.
    DuplicateCertificate,
    /// The target certificate does not meet the target constraints.
    TargetConstraints,
    /// No trust anchor has the name the path's last certificate gives as its issuer.
    NoTrustAnchor,
    /// The signature does not verify under the issuer's key (RFC 5280 Section 6.1.3 (a)
    /// (1)).
    InvalidSignature,
    /// The signature algorithm or the issuer's key is one the
    /// [`VerifierPolicy`](crate::operator::VerifierPolicy) does not accept, or one not
    /// served here.
    AlgorithmConstrained,
    /// The validation date is before the certificate's `notBefore`.
    NotYetValid,
    /// The validation date is after the certificate's `notAfter`.
    Expired,
    /// A CRL lists the certificate, for this reason.
    Revoked(CRLReason),
    /// The CRLs given do not settle whether the certificate is revoked.
    UndeterminedRevocationStatus,
    /// The certificate's issuer is not the subject of the one before it, or of the trust
    /// anchor.
    NameChaining,
    /// A name in the certificate is outside the subtrees a name constraints extension
    /// permits or within one it excludes, has no form that can be compared, or is of a form
    /// whose constraint is not processed here.
    InvalidName,
    /// No certificate policy is valid for the path where one is required, or a policy
    /// mapping names `anyPolicy`.
    InvalidPolicy,
    /// The policies of the path need more nodes than the policy tree holds.
    PolicyTreeTooLarge,
    /// The names, name constraints and policy mappings of the path ask for more
    /// comparisons than a validation makes
    /// ([`MAX_COMPARISONS`](crate::certpath::MAX_COMPARISONS)).
    TooManyComparisons,
    /// A certificate that issued another is not a CA certificate (Section 6.1.4 (k)).
    NotCACert,
    /// More certificates follow a CA certificate than its, or an earlier, path length
    /// constraint allows.
    PathTooLong,
    /// A certificate that issued another has a key usage extension without `keyCertSign`.
    InvalidKeyUsage,
    /// A certificate's key usage extension has a bit its key's algorithm is not for (RFC
    /// 9881 Section 5, for an ML-DSA key, RFC 10073 Section 5.2, for a Composite ML-DSA one,
    /// RFC 9909 Section 6, for an SLH-DSA one, and RFC 9802 Section 6, for an HSS one, which in
    /// an end entity's certificate is not for `keyCertSign` either). One that does not decode,
    /// as one with no bit does not, is [`Malformed`](Self::Malformed).
    KeyUsageNotForKey,
    /// A critical extension is not one path validation processes or the caller listed.
    UnrecognizedCriticalExtension,
    /// The builder found no certificate that meets the target constraints.
    NoTarget,
    /// The builder found no path from a target to a trust anchor.
    NoPath,
}

impl core::fmt::Display for CertPathError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if let Some(index) = self.index {
            write!(f, "certificate {index}: ")?;
        }
        match &self.reason {
            CertPathReason::Malformed(e) => write!(f, "{e}"),
            CertPathReason::EmptyPath => f.write_str("the path is empty"),
            CertPathReason::DuplicateCertificate => f.write_str("in the path twice"),
            CertPathReason::TargetConstraints => f.write_str("the target constraints are not met"),
            CertPathReason::NoTrustAnchor => f.write_str("no trust anchor issued it"),
            CertPathReason::InvalidSignature => f.write_str("the signature does not verify"),
            CertPathReason::AlgorithmConstrained => {
                f.write_str("the algorithm or key is not accepted")
            }
            CertPathReason::NotYetValid => f.write_str("not yet valid"),
            CertPathReason::Expired => f.write_str("expired"),
            CertPathReason::Revoked(reason) => write!(f, "revoked: {reason:?}"),
            CertPathReason::UndeterminedRevocationStatus => {
                f.write_str("the revocation status is undetermined")
            }
            CertPathReason::NameChaining => f.write_str("the issuer is not the name expected"),
            CertPathReason::InvalidName => f.write_str("a name breaks a name constraint"),
            CertPathReason::InvalidPolicy => f.write_str("no valid certificate policy"),
            CertPathReason::PolicyTreeTooLarge => f.write_str("the policy tree is too large"),
            CertPathReason::TooManyComparisons => {
                f.write_str("the names and policy mappings ask for too many comparisons")
            }
            CertPathReason::NotCACert => f.write_str("not a CA certificate"),
            CertPathReason::PathTooLong => f.write_str("a path length constraint is exceeded"),
            CertPathReason::InvalidKeyUsage => f.write_str("keyCertSign is not asserted"),
            CertPathReason::KeyUsageNotForKey => {
                f.write_str("the key usage is not one for the key's algorithm")
            }
            CertPathReason::UnrecognizedCriticalExtension => {
                f.write_str("a critical extension is not recognized")
            }
            CertPathReason::NoTarget => f.write_str("no target certificate"),
            CertPathReason::NoPath => f.write_str("no path to a trust anchor"),
        }
    }
}

impl core::error::Error for CertPathError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match &self.reason {
            CertPathReason::Malformed(e) => Some(e),
            _ => None,
        }
    }
}

/// An operator's or a decoder's refusal as a reason: a policy's and an unserved algorithm's
/// are [`CertPathReason::AlgorithmConstrained`], a signature's
/// [`CertPathReason::InvalidSignature`].
pub(in crate::certpath) fn reason_of(e: PKIXError) -> CertPathReason {
    match e {
        PKIXError::Signature(_) | PKIXError::UnusedBitsInSignature => {
            CertPathReason::InvalidSignature
        }
        PKIXError::NotAcceptedByPolicy
        | PKIXError::AlgorithmMismatch
        | PKIXError::UnsupportedKeyAlgorithm => CertPathReason::AlgorithmConstrained,
        e => CertPathReason::Malformed(e),
    }
}
