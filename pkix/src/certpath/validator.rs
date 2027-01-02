//! [`CertPathValidator`]: RFC 5280 Section 6.1.

use core::cell::Cell;

use crate::asn1::OID;
use crate::certpath::error::{CertPathError, CertPathReason, reason_of};
use crate::certpath::names::{check_certificate, names_match};
use crate::certpath::params::{PKIXParameters, TrustAnchor};
use crate::certpath::path::CertPath;
use crate::certpath::policy::{PolicyTree, qualifiers_are_read};
use crate::certpath::revocation::{self, Chain};
use crate::operator::AnyKeyVerifierProvider;
use crate::x509::oid::{
    ANY_POLICY, ID_ALG_HSS_LMS_HASHSIG, ID_ALG_ML_KEM_512, ID_ALG_ML_KEM_768, ID_ALG_ML_KEM_1024,
    ID_CE_BASIC_CONSTRAINTS, ID_CE_CERTIFICATE_POLICIES, ID_CE_CRL_DISTRIBUTION_POINTS,
    ID_CE_EXT_KEY_USAGE, ID_CE_INHIBIT_ANY_POLICY, ID_CE_ISSUER_ALT_NAME, ID_CE_KEY_USAGE,
    ID_CE_NAME_CONSTRAINTS, ID_CE_POLICY_CONSTRAINTS, ID_CE_POLICY_MAPPINGS,
    ID_CE_SUBJECT_ALT_NAME, ID_ED448, ID_ED25519, ID_ML_DSA_44, ID_ML_DSA_65, ID_ML_DSA_87,
    ID_X448, ID_X25519,
};
use crate::x509::{Certificate, Extensions, KeyUsage, SubjectPublicKeyInfo, Version};

/// The comparisons one validation makes of a name with a subtree of a name constraints
/// extension and of a policy with a policy mapping, after which the path is refused
/// ([`CertPathReason::TooManyComparisons`]): two certificates can be written to ask for
/// the product of their lengths. A comparison counts for what is read to make it: one more
/// for each 64 octets of the two names and of the subtrees gone through, and a directory
/// name for the attributes compared.
pub const MAX_COMPARISONS: usize = 1 << 18;

/// What is left of [`MAX_COMPARISONS`] in one validation.
pub(in crate::certpath) struct Comparisons(usize);

impl Comparisons {
    pub(in crate::certpath) const fn new() -> Self {
        Comparisons(MAX_COMPARISONS)
    }

    /// Takes `count` comparisons.
    ///
    /// # Errors
    /// [`CertPathReason::TooManyComparisons`] when fewer are left.
    pub(in crate::certpath) fn spend(&mut self, count: usize) -> Result<(), CertPathReason> {
        self.0 = self.0.checked_sub(count).ok_or(CertPathReason::TooManyComparisons)?;
        Ok(())
    }
}

/// The extensions the algorithm processes, or that say nothing a path's validity depends
/// on: a certificate with any other marked critical is refused unless the caller lists it
/// ([`PKIXParameters::with_recognized_critical_extensions`]).
const RECOGNIZED: [OID<'static>; 11] = [
    ID_CE_BASIC_CONSTRAINTS,
    ID_CE_KEY_USAGE,
    ID_CE_CERTIFICATE_POLICIES,
    ID_CE_POLICY_MAPPINGS,
    ID_CE_NAME_CONSTRAINTS,
    ID_CE_POLICY_CONSTRAINTS,
    ID_CE_INHIBIT_ANY_POLICY,
    ID_CE_SUBJECT_ALT_NAME,
    ID_CE_ISSUER_ALT_NAME,
    ID_CE_EXT_KEY_USAGE,
    ID_CE_CRL_DISTRIBUTION_POINTS,
];

/// What a validation that succeeded found (Section 6.1.6), with the path as a validated
/// one.
#[derive(Clone, Debug)]
#[allow(clippy::upper_case_acronyms)]
pub struct PKIXCertPathValidatorResult<'p, 's, 'a> {
    cert_path: CertPath<'p, 'a>,
    trust_anchor: &'s TrustAnchor<'a>,
    policy_tree: Option<PolicyTree<'a>>,
    public_key: SubjectPublicKeyInfo<'a>,
}

/// What a [`CertPathBuilder`](crate::certpath::CertPathBuilder) returns: the validation
/// result of the path it built.
#[allow(clippy::upper_case_acronyms)]
pub type PKIXCertPathBuilderResult<'p, 's, 'a> = PKIXCertPathValidatorResult<'p, 's, 'a>;

impl<'p, 's, 'a> PKIXCertPathValidatorResult<'p, 's, 'a> {
    pub(in crate::certpath) fn new(
        cert_path: CertPath<'p, 'a>,
        outcome: Outcome<'s, 'a>,
        policy_tree: Option<PolicyTree<'a>>,
    ) -> Self {
        PKIXCertPathValidatorResult {
            cert_path,
            trust_anchor: outcome.trust_anchor,
            policy_tree,
            public_key: outcome.public_key,
        }
    }

    /// The path, [validated](CertPath::is_validated).
    pub const fn cert_path(&self) -> &CertPath<'p, 'a> {
        &self.cert_path
    }

    /// The trust anchor the path was validated under.
    pub const fn trust_anchor(&self) -> &'s TrustAnchor<'a> {
        self.trust_anchor
    }

    /// The valid policy tree; `None` when no policy is valid for the path, which then
    /// succeeded because none was required.
    pub const fn policy_tree(&self) -> Option<&PolicyTree<'a>> {
        self.policy_tree.as_ref()
    }

    /// The target certificate's public key, with its algorithm and parameters.
    pub const fn public_key(&self) -> &SubjectPublicKeyInfo<'a> {
        &self.public_key
    }
}

/// A validation's outputs, apart from the path and the valid policy tree, which is left
/// where [`validate`] is told to work on it.
pub(in crate::certpath) struct Outcome<'s, 'a> {
    trust_anchor: &'s TrustAnchor<'a>,
    public_key: SubjectPublicKeyInfo<'a>,
}

/// Validates certification paths by the algorithm of RFC 5280 Section 6.1.
#[derive(Clone, Copy, Debug, Default)]
pub struct CertPathValidator;

impl CertPathValidator {
    /// The validator.
    pub const fn new() -> Self {
        CertPathValidator
    }

    /// Validates `cert_path` under `params`: every certificate's signature, dates, issuer
    /// name and revocation status, the name constraints, the certificate policies, and
    /// that each certificate but the target is a CA's within its path length constraint.
    ///
    /// # Errors
    /// A [`CertPathError`] whose reason says which check failed and whose index says for
    /// which certificate.
    pub fn validate<'p, 's, 'a>(
        &self,
        cert_path: &'p CertPath<'_, 'a>,
        params: &PKIXParameters<'s, 'a>,
    ) -> Result<PKIXCertPathValidatorResult<'p, 's, 'a>, CertPathError> {
        let mut policy_tree = None;
        let outcome = validate(cert_path, params, 0, &mut policy_tree)?;
        Ok(PKIXCertPathValidatorResult::new(cert_path.as_validated(), outcome, policy_tree))
    }
}

/// The trust anchor that issued `top`, the path's last certificate: the first of the name
/// whose key verifies it.
fn anchor_of<'s, 'a>(
    top: &Certificate<'a>,
    index: usize,
    params: &PKIXParameters<'s, 'a>,
) -> Result<&'s TrustAnchor<'a>, CertPathError> {
    let mut refusal = CertPathReason::NoTrustAnchor;
    for anchor in params.trust_anchors {
        if !names_match(anchor.ca_name(), &top.tbs().issuer) {
            continue;
        }
        match verify(top, anchor.ca_public_key(), params) {
            Ok(()) => return Ok(anchor),
            Err(reason) => refusal = reason,
        }
    }
    Err(CertPathError::at(refusal, index))
}

/// Section 6.1.3 (a) (1).
fn verify(
    certificate: &Certificate<'_>,
    key: &SubjectPublicKeyInfo<'_>,
    params: &PKIXParameters<'_, '_>,
) -> Result<(), CertPathReason> {
    // The provider is used where `from_spki` returns it, and its policy set there: taken
    // out of the result, and again through `with_policy`, it is in this frame once for
    // each move, at the size of the largest key served.
    let mut provider = AnyKeyVerifierProvider::from_spki(key);
    let Ok(held) = &mut provider else {
        return provider.map(drop).map_err(reason_of);
    };
    held.set_policy(params.verifier_policy).map_err(reason_of)?;
    certificate.verify_signature(held).map_err(reason_of)
}

/// The path validation algorithm. Certificate `i` of the RFC, counted from the trust
/// anchor, is at `n - i` in the path, which has its target first.
///
/// `nesting` is 0 for a caller's path and counts up for the path of a CRL signer that the
/// revocation check of another path is having validated.
///
/// The valid policy tree is worked on in `policy_tree`, whatever that held, and is left
/// there for a path that validates: `None` when no policy is valid for it. On an error
/// what the place holds is not a result. The tree is the bulk of a validation's state, so
/// it has one place, the caller's, and is not returned through each frame between.
pub(in crate::certpath) fn validate<'s, 'a>(
    cert_path: &CertPath<'_, 'a>,
    params: &PKIXParameters<'s, 'a>,
    nesting: usize,
    policy_tree: &mut Option<PolicyTree<'a>>,
) -> Result<Outcome<'s, 'a>, CertPathError> {
    let n = cert_path.len();
    let (Some(target), Some(top)) = (cert_path.target(), cert_path.get(n.wrapping_sub(1))) else {
        return Err(CertPathError::new(CertPathReason::EmptyPath));
    };
    // Section 6.1: "A certificate MUST NOT appear more than once in a prospective
    // certification path."
    for (index, certificate) in cert_path.certificates().enumerate() {
        if cert_path.certificates().take(index).any(|earlier| earlier == certificate) {
            return Err(CertPathError::at(CertPathReason::DuplicateCertificate, index));
        }
    }
    if params.target_constraints.as_ref().is_some_and(|selector| !selector.matches(target)) {
        return Err(CertPathError::at(CertPathReason::TargetConstraints, 0));
    }
    let trust_anchor = anchor_of(top, n - 1, params)?;

    // Section 6.1.2. The counters are n+1 when their input is not set; the permitted and
    // excluded subtrees are the name constraints of the certificates already processed,
    // read again for each certificate checked.
    let unset = u32::try_from(n).unwrap_or(u32::MAX).saturating_add(1);
    let tree = PolicyTree::start_in(policy_tree);
    // Whether valid_policy_tree is not NULL.
    let mut has_tree = true;
    let mut explicit_policy = if params.explicit_policy_required { 0 } else { unset };
    let mut inhibit_any_policy = if params.any_policy_inhibited { 0 } else { unset };
    let mut policy_mapping = if params.policy_mapping_inhibited { 0 } else { unset };
    let mut working_public_key = trust_anchor.ca_public_key();
    let mut working_issuer_name = trust_anchor.ca_name();
    let mut max_path_length = unset - 1;
    let mut previous_mappings = None;
    let mut comparisons = Comparisons::new();
    let signer_builds = Cell::new(revocation::MAX_SIGNER_BUILDS);

    for i in 1..=n {
        let index = n - i;
        let Some(certificate) = cert_path.get(index) else {
            return Err(CertPathError::new(CertPathReason::EmptyPath));
        };
        let fail = |reason| CertPathError::at(reason, index);
        let malformed = |e| CertPathError::at(CertPathReason::Malformed(e), index);
        let tbs = certificate.tbs();
        let extensions = certificate.extensions();
        let self_issued = names_match(&tbs.issuer, &tbs.subject);

        // Section 6.1.3 (a)
        verify(certificate, working_public_key, params).map_err(fail)?;
        if params.date.fields() < tbs.validity.not_before.fields() {
            return Err(fail(CertPathReason::NotYetValid));
        }
        if params.date.fields() > tbs.validity.not_after.fields() {
            return Err(fail(CertPathReason::Expired));
        }
        if !names_match(&tbs.issuer, working_issuer_name) {
            return Err(fail(CertPathReason::NameChaining));
        }
        check_key(certificate, i < n).map_err(fail)?;
        if params.revocation_enabled {
            let signer_builds = &signer_builds;
            let chain = Chain { cert_path, index, trust_anchor, params, nesting, signer_builds };
            revocation::check(&chain).map_err(fail)?;
        }

        // (b) and (c)
        if !self_issued || i == n {
            if let Some(constraints) = trust_anchor.name_constraints() {
                check_certificate(certificate, constraints, &mut comparisons).map_err(fail)?;
            }
            for above in (index + 1..n).rev() {
                let constraints = match cert_path.get(above).and_then(Certificate::extensions) {
                    Some(extensions) => extensions
                        .name_constraints()
                        .map_err(|e| CertPathError::at(CertPathReason::Malformed(e), above))?,
                    None => None,
                };
                if let Some(constraints) = constraints {
                    check_certificate(certificate, &constraints, &mut comparisons).map_err(fail)?;
                }
            }
        }

        // (d) and (e)
        let policies = match extensions {
            Some(extensions) => extensions.certificate_policies().map_err(malformed)?,
            None => None,
        };
        has_tree = match &policies {
            Some(policies) if has_tree => {
                let any_policy = inhibit_any_policy > 0 || (i < n && self_issued);
                tree.process(i, policies, previous_mappings.as_ref(), any_policy, &mut comparisons)
                    .map_err(fail)?
            }
            _ => false,
        };
        // (f)
        if explicit_policy == 0 && !has_tree {
            return Err(fail(CertPathReason::InvalidPolicy));
        }

        let constraints = match extensions {
            Some(extensions) => extensions.policy_constraints().map_err(malformed)?,
            None => None,
        };
        let mut unrecognized = false;
        for extension in extensions.iter().flat_map(|extensions| extensions.iter()) {
            let extension = extension.map_err(|e| malformed(e.into()))?;
            unrecognized |= extension.critical
                && !RECOGNIZED.contains(&extension.extn_id)
                && !params.recognized_critical_extensions.contains(&extension.extn_id);
            // Section 4.2.1.4: "If this extension is critical, the path validation software
            // MUST be able to interpret this extension (including the optional qualifier),
            // or MUST reject the certificate."
            if extension.critical
                && extension.extn_id == ID_CE_CERTIFICATE_POLICIES
                && let Some(policies) = &policies
            {
                unrecognized |= !qualifiers_are_read(policies).map_err(malformed)?;
            }
        }

        if i == n {
            // Section 6.1.5 (a), (b) and (f).
            explicit_policy = explicit_policy.saturating_sub(1);
            if constraints.is_some_and(|c| c.require_explicit_policy == Some(0)) {
                explicit_policy = 0;
            }
            if unrecognized {
                return Err(fail(CertPathReason::UnrecognizedCriticalExtension));
            }
            break;
        }

        // Section 6.1.4 (a) and (b)
        let mappings = match extensions {
            Some(extensions) => extensions.policy_mappings().map_err(malformed)?,
            None => None,
        };
        if let Some(mappings) = &mappings {
            for mapping in mappings.iter() {
                let mapping = mapping.map_err(|e| malformed(e.into()))?;
                if mapping.issuer_domain_policy == ANY_POLICY
                    || mapping.subject_domain_policy == ANY_POLICY
                {
                    return Err(fail(CertPathReason::InvalidPolicy));
                }
            }
            if has_tree {
                let any_qualifiers = policies
                    .iter()
                    .flat_map(|policies| policies.iter())
                    .flatten()
                    .find(|policy| policy.policy_identifier == ANY_POLICY)
                    .and_then(|policy| policy.policy_qualifiers);
                has_tree =
                    tree.map(i, mappings, policy_mapping > 0, &any_qualifiers).map_err(fail)?;
            }
        }
        // (c) to (f). No algorithm served here inherits its parameters from the issuer's
        // key, so the working parameters are the key's own.
        working_issuer_name = &tbs.subject;
        working_public_key = &tbs.subject_public_key_info;
        // (g): the extension is read when the certificates after this one are checked.
        // (h)
        if !self_issued {
            explicit_policy = explicit_policy.saturating_sub(1);
            policy_mapping = policy_mapping.saturating_sub(1);
            inhibit_any_policy = inhibit_any_policy.saturating_sub(1);
        }
        // (i) and (j)
        if let Some(constraints) = constraints {
            if let Some(required) = constraints.require_explicit_policy {
                explicit_policy = explicit_policy.min(required);
            }
            if let Some(inhibited) = constraints.inhibit_policy_mapping {
                policy_mapping = policy_mapping.min(inhibited);
            }
        }
        let inhibit = match extensions {
            Some(extensions) => extensions.inhibit_any_policy().map_err(malformed)?,
            None => None,
        };
        if let Some(inhibit) = inhibit {
            inhibit_any_policy = inhibit_any_policy.min(inhibit);
        }
        // (k): a version 1 or version 2 certificate is not taken for a CA's.
        let basic = match extensions {
            Some(extensions) => extensions.basic_constraints().map_err(malformed)?,
            None => None,
        };
        let Some(basic) = basic.filter(|basic| tbs.version == Version::V3 && basic.is_ca()) else {
            return Err(fail(CertPathReason::NotCACert));
        };
        // (l) and (m)
        if !self_issued {
            if max_path_length == 0 {
                return Err(fail(CertPathReason::PathTooLong));
            }
            max_path_length -= 1;
        }
        if let Some(constraint) = basic.path_len_constraint() {
            max_path_length = max_path_length.min(constraint);
        }
        // (n)
        if !certificate.key_usage_allows(KeyUsage::keyCertSign).map_err(malformed)? {
            return Err(fail(CertPathReason::InvalidKeyUsage));
        }
        // (o)
        if unrecognized {
            return Err(fail(CertPathReason::UnrecognizedCriticalExtension));
        }
        previous_mappings = mappings;
    }

    // Section 6.1.5 (g)
    let any_acceptable =
        params.initial_policies.is_empty() || params.initial_policies.contains(&ANY_POLICY);
    if !any_acceptable && has_tree {
        has_tree = tree
            .intersect(n, params.initial_policies)
            .map_err(|reason| CertPathError::at(reason, 0))?;
    }
    if explicit_policy == 0 && !has_tree {
        return Err(CertPathError::at(CertPathReason::InvalidPolicy, 0));
    }
    if !has_tree {
        *policy_tree = None;
    }
    Ok(Outcome { trust_anchor, public_key: target.tbs().subject_public_key_info.clone() })
}

/// The identifiers of the Composite ML-DSA keys (RFC 10073 Section 6).
const MLDSA_COMPOSITE_KEYS: [OID<'static>; 18] = [
    crate::x509::oid::ID_MLDSA44_RSA2048_PSS_SHA256,
    crate::x509::oid::ID_MLDSA44_RSA2048_PKCS15_SHA256,
    crate::x509::oid::ID_MLDSA44_ED25519_SHA512,
    crate::x509::oid::ID_MLDSA44_ECDSA_P256_SHA256,
    crate::x509::oid::ID_MLDSA65_RSA3072_PSS_SHA512,
    crate::x509::oid::ID_MLDSA65_RSA3072_PKCS15_SHA512,
    crate::x509::oid::ID_MLDSA65_RSA4096_PSS_SHA512,
    crate::x509::oid::ID_MLDSA65_RSA4096_PKCS15_SHA512,
    crate::x509::oid::ID_MLDSA65_ECDSA_P256_SHA512,
    crate::x509::oid::ID_MLDSA65_ECDSA_P384_SHA512,
    crate::x509::oid::ID_MLDSA65_ECDSA_BRAINPOOLP256R1_SHA512,
    crate::x509::oid::ID_MLDSA65_ED25519_SHA512,
    crate::x509::oid::ID_MLDSA87_ECDSA_P384_SHA512,
    crate::x509::oid::ID_MLDSA87_ECDSA_BRAINPOOLP384R1_SHA512,
    crate::x509::oid::ID_MLDSA87_ED448_SHAKE256,
    crate::x509::oid::ID_MLDSA87_RSA3072_PSS_SHA512,
    crate::x509::oid::ID_MLDSA87_RSA4096_PSS_SHA512,
    crate::x509::oid::ID_MLDSA87_ECDSA_P521_SHA512,
];

/// The last arc of `algorithm`, where it is one of NIST's `sigAlgs`, 2.16.840.1.101.3.4.3.
fn sig_algs_arc(algorithm: &OID<'_>) -> Option<u8> {
    const SIG_ALGS: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03];
    match algorithm.as_bytes().strip_prefix(SIG_ALGS) {
        Some(&[arc]) => Some(arc),
        _ => None,
    }
}

/// The key usages that the RFC of a key's algorithm gives a certificate that has the extension.
struct KeyUsageRule {
    /// Each of these is there.
    required: u16,
    /// And none but those and these.
    optional: u16,
    /// Or these, which do not do by themselves.
    tolerated: u16,
}

impl KeyUsageRule {
    /// The rule for the key of `certificate`, if its algorithm has one.
    fn of(certificate: &Certificate<'_>) -> Result<Option<Self>, CertPathReason> {
        let algorithm = &certificate.tbs().subject_public_key_info.algorithm.algorithm;
        let signs = KeyUsage::digitalSignature | KeyUsage::nonRepudiation | KeyUsage::cRLSign;

        // RFC 9881 Section 5, for an ML-DSA key: "the keyUsage extension MUST have at least one of
        // the following bits set" (digitalSignature, nonRepudiation, keyCertSign, cRLSign), and
        // "ML-DSA subject public keys cannot be used to establish keys or encrypt data, so the
        // keyUsage extension MUST NOT have any of the following bits set", which are the other
        // five. RFC 10073 Section 5.2 has the same of a certificate "that includes an OID
        // indicating a Composite ML-DSA algorithm in the SubjectPublicKeyInfo", in the same words,
        // and RFC 9909 Section 6 the same bits of one with a Pure SLH-DSA key (`sigAlgs` 20 to 31,
        // its Section 3) or a HashSLH-DSA key (35 to 46).
        if [ID_ML_DSA_44, ID_ML_DSA_65, ID_ML_DSA_87].contains(algorithm)
            || MLDSA_COMPOSITE_KEYS.contains(algorithm)
            || matches!(sig_algs_arc(algorithm), Some(20..=31 | 35..=46))
        {
            return Ok(Some(KeyUsageRule {
                required: 0,
                optional: signs | KeyUsage::keyCertSign,
                tolerated: 0,
            }));
        }

        // RFC 9802 Section 6, for an HSS key: the key usage extension of a CA certificate "MUST
        // contain at least one of the following values: digitalSignature, nonRepudiation,
        // keyCertSign, or cRLSign. However, it MUST NOT contain other values", and that of an end
        // entity certificate the same less keyCertSign.
        if *algorithm == ID_ALG_HSS_LMS_HASHSIG {
            let optional = if is_ca(certificate)? { signs | KeyUsage::keyCertSign } else { signs };
            return Ok(Some(KeyUsageRule { required: 0, optional, tolerated: 0 }));
        }

        // RFC 9295 Section 3, for an Ed25519 or Ed448 key. In a certification authority
        // certificate "the keyUsage extension MUST contain: keyCertSign and zero or more of the
        // following: nonRepudiation digitalSignature cRLSign", and in an end-entity certificate it
        // "MUST contain at least one of the following: nonRepudiation digitalSignature cRLSign";
        // the others "MUST NOT be present" in either.
        //
        // The section's third kind is a CRL issuer's, which "MUST contain: cRLSign". One that is no
        // CA is an end entity here: with cRLSign the two lists are the same, and without it a CRL
        // is not taken from it (`signs_crls`).
        //
        // An end entity's keyEncipherment departs from that "MUST NOT": beside one of its three it
        // is accepted. OpenSSL's example configuration (`v3_req` of `openssl.cnf`) writes it
        // whatever the key, and the key cannot encipher, so the bit gives nobody anything.
        if [ID_ED25519, ID_ED448].contains(algorithm) {
            // Without the extension it does not matter which kind it is.
            if key_usage(certificate)?.is_none() {
                return Ok(None);
            }
            let (required, tolerated) = if is_ca(certificate)? {
                (KeyUsage::keyCertSign, 0)
            } else {
                (0, KeyUsage::keyEncipherment)
            };
            return Ok(Some(KeyUsageRule { required, optional: signs, tolerated }));
        }

        // The same section, for an X25519 or X448 key: "the following MUST be present:
        // keyAgreement. One of the following MAY also be present: encipherOnly decipherOnly", and
        // the other six "MUST NOT be present".
        if [ID_X25519, ID_X448].contains(algorithm) {
            let both = KeyUsage::encipherOnly | KeyUsage::decipherOnly;
            let has_both = key_usage(certificate)?.is_some_and(|usage| usage.has(both));
            return Ok(Some(KeyUsageRule {
                required: KeyUsage::keyAgreement,
                optional: if has_both { 0 } else { both },
                tolerated: 0,
            }));
        }

        // RFC 9935 Section 5, for an ML-KEM key: "keyEncipherement MUST be the only key usage set
        // for certificates that indicate id-alg-ml-kem-* in SubjectPublicKeyInfo".
        if [ID_ALG_ML_KEM_512, ID_ALG_ML_KEM_768, ID_ALG_ML_KEM_1024].contains(algorithm) {
            return Ok(Some(KeyUsageRule {
                required: KeyUsage::keyEncipherment,
                optional: 0,
                tolerated: 0,
            }));
        }
        Ok(None)
    }
}

/// What the RFC of the algorithm of a certificate's key says of a certificate with such a key,
/// whichever algorithm it is signed with. `issues` is whether the path has a certificate that this
/// one issued. A certificate without a key usage extension breaks no [`KeyUsageRule`], and one that
/// has the extension has at least one bit, or it does not decode.
fn check_key(certificate: &Certificate<'_>, issues: bool) -> Result<(), CertPathReason> {
    // RFC 9881 Section 8.3: "public keys identified by id-hash-ml-dsa-44-with-sha512,
    // id-hash-ml-dsa-65-with-sha512, and id-hash-ml-dsa-87-with-sha512 MUST NOT be in X.509
    // certificates used for CRLs, OCSP, certificate issuance, and related PKIX protocols". They are
    // `sigAlgs` 32 to 34. A signature under one of them is refused with its algorithm.
    let algorithm = &certificate.tbs().subject_public_key_info.algorithm.algorithm;
    if matches!(sig_algs_arc(algorithm), Some(32..=34)) {
        return Err(CertPathReason::AlgorithmConstrained);
    }

    let Some(rule) = KeyUsageRule::of(certificate)? else { return Ok(()) };
    let Some(usage) = key_usage(certificate)? else { return Ok(()) };
    // An issuer without keyCertSign is refused at Section 6.1.4 (n), whatever its key.
    let required = if issues { rule.required & !KeyUsage::keyCertSign } else { rule.required };
    let allowed = rule.required | rule.optional | rule.tolerated;
    if !usage.has(required) || !usage.has_only(allowed) || usage.has_only(rule.tolerated) {
        return Err(CertPathReason::KeyUsageNotForKey);
    }
    Ok(())
}

fn key_usage<'a>(certificate: &Certificate<'a>) -> Result<Option<KeyUsage<'a>>, CertPathReason> {
    let usage = certificate.extensions().map(Extensions::key_usage).transpose();
    Ok(usage.map_err(CertPathReason::Malformed)?.flatten())
}

/// Whether a certificate is a CA's or an end entity's: RFC 5280 Section 4.2.1.9 tells the two
/// apart, by the cA boolean of the basic constraints.
fn is_ca(certificate: &Certificate<'_>) -> Result<bool, CertPathReason> {
    let basic = certificate.extensions().map(Extensions::basic_constraints).transpose();
    Ok(basic.map_err(CertPathReason::Malformed)?.flatten().is_some_and(|basic| basic.is_ca()))
}

/// Section 6.3.3 (f): "If a key usage extension is present in the CRL issuer's
/// certificate, verify that the cRLSign bit is set."
pub(in crate::certpath) fn signs_crls(
    certificate: &Certificate<'_>,
) -> Result<bool, CertPathReason> {
    certificate.key_usage_allows(KeyUsage::cRLSign).map_err(CertPathReason::Malformed)
}
