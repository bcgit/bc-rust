//! The inputs: trust anchors, the target selector and the two parameter sets.

use crate::asn1::{Int, OID};
use crate::operator::VerifierPolicy;
use crate::x509::{
    Certificate, CertificateList, Name, NameConstraints, SubjectPublicKeyInfo, Time,
};
use core::time::Duration;

/// A most-trusted CA: the name and public key a path's last certificate must have been
/// issued under (RFC 5280 Section 6.1.1 (d)). It "is trusted because it was delivered to
/// the path processing procedure by some trustworthy out-of-band procedure": nothing here
/// checks a trust anchor, its certificate's signature and dates included.
#[derive(Clone, Debug)]
pub struct TrustAnchor<'a> {
    ca_name: Name<'a>,
    ca_public_key: SubjectPublicKeyInfo<'a>,
    trusted_cert: Option<Certificate<'a>>,
    name_constraints: Option<NameConstraints<'a>>,
}

impl<'a> TrustAnchor<'a> {
    /// The anchor `trusted_cert` describes: "the name in the subject field is used as the
    /// trusted issuer name and the contents of the subjectPublicKeyInfo field is used as
    /// the source of the trusted public key algorithm and the trusted public key". Its
    /// extensions are not applied to the path, a name constraints extension included; see
    /// [`with_name_constraints`](Self::with_name_constraints).
    pub fn from_certificate(trusted_cert: &Certificate<'a>) -> Self {
        TrustAnchor {
            ca_name: trusted_cert.tbs().subject.clone(),
            ca_public_key: trusted_cert.tbs().subject_public_key_info.clone(),
            trusted_cert: Some(trusted_cert.clone()),
            name_constraints: None,
        }
    }

    /// The anchor of this name and public key.
    pub const fn new(ca_name: Name<'a>, ca_public_key: SubjectPublicKeyInfo<'a>) -> Self {
        TrustAnchor { ca_name, ca_public_key, trusted_cert: None, name_constraints: None }
    }

    /// Constrains the names of every certificate of a path under this anchor, as a name
    /// constraints extension in a certificate above the path would.
    pub fn with_name_constraints(mut self, name_constraints: NameConstraints<'a>) -> Self {
        self.name_constraints = Some(name_constraints);
        self
    }

    /// The trusted issuer name.
    pub const fn ca_name(&self) -> &Name<'a> {
        &self.ca_name
    }

    /// The trusted public key, with its algorithm and parameters.
    pub const fn ca_public_key(&self) -> &SubjectPublicKeyInfo<'a> {
        &self.ca_public_key
    }

    /// The certificate the anchor was made from, if it was made from one.
    pub const fn trusted_cert(&self) -> Option<&Certificate<'a>> {
        self.trusted_cert.as_ref()
    }

    /// The name constraints given with the anchor.
    pub const fn name_constraints(&self) -> Option<&NameConstraints<'a>> {
        self.name_constraints.as_ref()
    }
}

/// Criteria a certificate is matched against, all of those given having to hold: the
/// target constraints of a validation, and what a builder looks for as its target.
#[derive(Clone, Debug, Default)]
pub struct X509CertSelector<'s, 'a> {
    certificate: Option<&'s Certificate<'a>>,
    subject: Option<Name<'s>>,
    issuer: Option<Name<'s>>,
    serial_number: Option<Int<'s>>,
    subject_key_identifier: Option<&'s [u8]>,
    key_usage: u16,
    extended_key_usage: &'s [OID<'s>],
}

impl<'s, 'a> X509CertSelector<'s, 'a> {
    /// The selector every certificate matches.
    pub const fn new() -> Self {
        X509CertSelector {
            certificate: None,
            subject: None,
            issuer: None,
            serial_number: None,
            subject_key_identifier: None,
            key_usage: 0,
            extended_key_usage: &[],
        }
    }

    /// Matches this certificate only. A builder given it takes it as the target without
    /// looking for it among the certificates it was given.
    pub const fn with_certificate(mut self, certificate: &'s Certificate<'a>) -> Self {
        self.certificate = Some(certificate);
        self
    }

    /// Matches certificates with this subject.
    pub fn with_subject(mut self, subject: Name<'s>) -> Self {
        self.subject = Some(subject);
        self
    }

    /// Matches certificates with this issuer.
    pub fn with_issuer(mut self, issuer: Name<'s>) -> Self {
        self.issuer = Some(issuer);
        self
    }

    /// Matches certificates with this serial number.
    pub const fn with_serial_number(mut self, serial_number: Int<'s>) -> Self {
        self.serial_number = Some(serial_number);
        self
    }

    /// Matches certificates whose subject key identifier extension has this value.
    pub const fn with_subject_key_identifier(mut self, key_identifier: &'s [u8]) -> Self {
        self.subject_key_identifier = Some(key_identifier);
        self
    }

    /// Matches certificates that allow every key usage in `bits`
    /// ([`KeyUsage`](crate::x509::KeyUsage)'s constants): ones without a key usage
    /// extension, which restricts nothing, and ones whose extension has every bit.
    pub const fn with_key_usage(mut self, bits: u16) -> Self {
        self.key_usage = bits;
        self
    }

    /// Matches certificates whose extended key usage extension lists every one of `purposes`.
    ///
    /// A certificate without the extension does not match, unlike one without a key usage under
    /// [`with_key_usage`](Self::with_key_usage), and nor does one that has `anyExtendedKeyUsage`
    /// in place of a purpose: "applications MAY require that the extended key usage extension be
    /// present and that a particular purpose be indicated" (RFC 5280 Section 4.2.1.12). It is
    /// for a purpose that gives its holder authority, such as `id-kp-cmcRA`. No `purposes` is no
    /// condition, and a certificate without the extension then matches.
    pub const fn with_extended_key_usage(mut self, purposes: &'s [OID<'s>]) -> Self {
        self.extended_key_usage = purposes;
        self
    }

    /// The certificate given to [`with_certificate`](Self::with_certificate).
    pub const fn certificate(&self) -> Option<&'s Certificate<'a>> {
        self.certificate
    }

    /// Whether `certificate` meets every criterion. One whose extensions do not decode
    /// does not.
    pub fn matches(&self, certificate: &Certificate<'_>) -> bool {
        use crate::certpath::names::names_match;
        let tbs = certificate.tbs();
        let extensions = certificate.extensions();
        self.certificate.is_none_or(|wanted| wanted == certificate)
            && self.subject.as_ref().is_none_or(|wanted| names_match(wanted, &tbs.subject))
            && self.issuer.as_ref().is_none_or(|wanted| names_match(wanted, &tbs.issuer))
            && self
                .serial_number
                .as_ref()
                .is_none_or(|wanted| wanted.as_bytes() == tbs.serial_number.as_bytes())
            && self.subject_key_identifier.is_none_or(|wanted| {
                extensions
                    .and_then(|extensions| extensions.subject_key_identifier().ok().flatten())
                    .is_some_and(|identifier| identifier.as_bytes() == wanted)
            })
            && (self.key_usage == 0
                || certificate.key_usage_allows(self.key_usage).unwrap_or(false))
            && (self.extended_key_usage.is_empty()
                || extensions
                    .and_then(|extensions| extensions.extended_key_usage().ok().flatten())
                    .is_some_and(|usage| {
                        self.extended_key_usage.iter().all(|p| usage.has(p).unwrap_or(false))
                    }))
    }
}

/// The inputs of the path validation algorithm (RFC 5280 Section 6.1.1), named as
/// `java.security.cert.PKIXParameters` names them. As made: any policy is acceptable, an
/// explicit policy is not required, policy mapping and `anyPolicy` are not inhibited, and
/// revocation checking is **on**, so a path is refused unless the CRLs given
/// ([`with_crls`](Self::with_crls)) settle the status of every certificate in it.
#[derive(Clone, Debug)]
pub struct PKIXParameters<'s, 'a> {
    pub(in crate::certpath) trust_anchors: &'s [TrustAnchor<'a>],
    pub(in crate::certpath) date: Time,
    pub(in crate::certpath) initial_policies: &'s [OID<'a>],
    pub(in crate::certpath) explicit_policy_required: bool,
    pub(in crate::certpath) policy_mapping_inhibited: bool,
    pub(in crate::certpath) any_policy_inhibited: bool,
    pub(in crate::certpath) revocation_enabled: bool,
    pub(in crate::certpath) use_deltas: bool,
    pub(in crate::certpath) max_crl_age: Option<Duration>,
    pub(in crate::certpath) target_constraints: Option<X509CertSelector<'s, 'a>>,
    pub(in crate::certpath) certificates: &'s [Certificate<'a>],
    pub(in crate::certpath) crls: &'s [CertificateList<'a>],
    pub(in crate::certpath) verifier_policy: VerifierPolicy<'s>,
    pub(in crate::certpath) recognized_critical_extensions: &'s [OID<'s>],
}

impl<'s, 'a> PKIXParameters<'s, 'a> {
    /// Parameters for validation at `date` under any of `trust_anchors`. There is no clock
    /// here: the date is the caller's, the current one or one in the past. At a past date a
    /// certificate that the CRLs given list with no reason, or for a compromise, is refused
    /// though it was revoked after that date (see the [module](crate::certpath)'s Security
    /// Considerations).
    pub const fn new(trust_anchors: &'s [TrustAnchor<'a>], date: Time) -> Self {
        PKIXParameters {
            trust_anchors,
            date,
            initial_policies: &[],
            explicit_policy_required: false,
            policy_mapping_inhibited: false,
            any_policy_inhibited: false,
            revocation_enabled: true,
            use_deltas: true,
            max_crl_age: None,
            target_constraints: None,
            certificates: &[],
            crls: &[],
            verifier_policy: VerifierPolicy::new(),
            recognized_critical_extensions: &[],
        }
    }

    /// The user-initial-policy-set: the policies acceptable to the caller. Empty, as it is
    /// to begin with, or containing `anyPolicy`, it is any-policy.
    pub const fn with_initial_policies(mut self, initial_policies: &'s [OID<'a>]) -> Self {
        self.initial_policies = initial_policies;
        self
    }

    /// initial-explicit-policy: whether "the path must be valid for at least one of the
    /// certificate policies in the user-initial-policy-set".
    pub const fn with_explicit_policy_required(mut self, required: bool) -> Self {
        self.explicit_policy_required = required;
        self
    }

    /// initial-policy-mapping-inhibit: whether policy mapping is disallowed in the path.
    pub const fn with_policy_mapping_inhibited(mut self, inhibited: bool) -> Self {
        self.policy_mapping_inhibited = inhibited;
        self
    }

    /// initial-any-policy-inhibit: whether `anyPolicy` in a certificate is ignored.
    pub const fn with_any_policy_inhibited(mut self, inhibited: bool) -> Self {
        self.any_policy_inhibited = inhibited;
        self
    }

    /// Whether each certificate's revocation status is looked up in the CRLs (Section
    /// 6.1.3 (a) (3)). Turned off, revocation is the caller's to establish.
    pub const fn with_revocation_enabled(mut self, enabled: bool) -> Self {
        self.revocation_enabled = enabled;
        self
    }

    /// use-deltas (Section 6.3.1 (b)): whether a delta CRL among the CRLs given is applied
    /// to the complete CRL it updates. On to begin with.
    pub const fn with_use_deltas(mut self, use_deltas: bool) -> Self {
        self.use_deltas = use_deltas;
        self
    }

    /// What the target certificate must match for the path to be valid.
    pub fn with_target_constraints(mut self, selector: X509CertSelector<'s, 'a>) -> Self {
        self.target_constraints = Some(selector);
        self
    }

    /// The certificates a [`CertPathBuilder`](crate::certpath::CertPathBuilder) builds
    /// from. The validator looks among them only for the certificate of a CRL's signer,
    /// when a CRL is signed by a key no certificate of the path holds.
    pub const fn with_certificates(mut self, certificates: &'s [Certificate<'a>]) -> Self {
        self.certificates = certificates;
        self
    }

    /// The CRLs revocation is checked against. Nothing is fetched: a certificate whose
    /// status these do not settle is refused.
    pub const fn with_crls(mut self, crls: &'s [CertificateList<'a>]) -> Self {
        self.crls = crls;
        self
    }

    /// The greatest age of a CRL that is used: the time, in whole seconds, from its
    /// `thisUpdate` to the validation date. `None`, as it is to begin with, is no limit but
    /// each CRL's `nextUpdate`, and a CRL without one is then not used; under a limit a CRL
    /// is out of date at whichever comes first, and one without a `nextUpdate` at the limit.
    /// The age is not counted from when a CRL was obtained, which is not known here.
    pub const fn with_max_crl_age(mut self, max_crl_age: Option<Duration>) -> Self {
        self.max_crl_age = max_crl_age;
        self
    }

    /// Narrows the signature algorithms, curves and RSA key sizes accepted of the
    /// certificates and CRLs, or widens what a signature may be over: a certificate or CRL
    /// that is not DER is verified over its DER form, and over its encoding as it was read
    /// only under [`VerifierPolicy::accept_signed_as_read`].
    pub const fn with_verifier_policy(mut self, policy: VerifierPolicy<'s>) -> Self {
        self.verifier_policy = policy;
        self
    }

    /// Extensions the caller processes itself, so that a certificate having one marked
    /// critical is not refused for it (Section 6.1.4 (o), Section 6.1.5 (f)).
    pub const fn with_recognized_critical_extensions(mut self, extensions: &'s [OID<'s>]) -> Self {
        self.recognized_critical_extensions = extensions;
        self
    }

    /// The trust anchors.
    pub const fn trust_anchors(&self) -> &'s [TrustAnchor<'a>] {
        self.trust_anchors
    }

    /// The date validation is for.
    pub const fn date(&self) -> &Time {
        &self.date
    }

    /// The target constraints.
    #[cfg(feature = "alloc")]
    pub(crate) const fn target_constraints(&self) -> Option<&X509CertSelector<'s, 'a>> {
        self.target_constraints.as_ref()
    }

    /// The certificates to build from.
    #[cfg(feature = "alloc")]
    pub(crate) const fn certificates(&self) -> &'s [Certificate<'a>] {
        self.certificates
    }

    /// What the signatures are verified under.
    pub(crate) const fn verifier_policy(&self) -> &VerifierPolicy<'s> {
        &self.verifier_policy
    }

    /// Whether revocation is checked.
    pub const fn is_revocation_enabled(&self) -> bool {
        self.revocation_enabled
    }
}

/// The inputs of a [`CertPathBuilder`](crate::certpath::CertPathBuilder): validation
/// parameters, which hold the certificates to build from
/// ([`PKIXParameters::with_certificates`]), what the target must match, and how long a path
/// may be.
#[derive(Clone, Debug)]
pub struct PKIXBuilderParameters<'s, 'a> {
    pub(in crate::certpath) parameters: PKIXParameters<'s, 'a>,
    pub(in crate::certpath) max_path_length: Option<usize>,
}

impl<'s, 'a> PKIXBuilderParameters<'s, 'a> {
    /// The default of [`with_max_path_length`](Self::with_max_path_length).
    pub const DEFAULT_MAX_PATH_LENGTH: usize = 5;

    /// Builder parameters over `parameters`, for a target that matches
    /// `target_constraints`.
    pub fn new(
        parameters: PKIXParameters<'s, 'a>,
        target_constraints: X509CertSelector<'s, 'a>,
    ) -> Self {
        PKIXBuilderParameters {
            parameters: parameters.with_target_constraints(target_constraints),
            max_path_length: Some(Self::DEFAULT_MAX_PATH_LENGTH),
        }
    }

    /// The most certificates that are not self-issued a path may have between its target
    /// and its trust anchor; `None` for no limit but the storage's. 5 to begin with.
    pub const fn with_max_path_length(mut self, max_path_length: Option<usize>) -> Self {
        self.max_path_length = max_path_length;
        self
    }

    /// The validation parameters.
    pub const fn parameters(&self) -> &PKIXParameters<'s, 'a> {
        &self.parameters
    }
}
