//! [`CertPathBuilder`].

use crate::certpath::error::{CertPathError, CertPathReason};
use crate::certpath::names::names_match;
use crate::certpath::params::PKIXBuilderParameters;
use crate::certpath::path::{CertPath, Certs};
use crate::certpath::policy::PolicyTree;
use crate::certpath::validator::{Outcome, PKIXCertPathBuilderResult, validate};
use crate::x509::Certificate;

/// The candidate paths one build validates before it gives up: certificates that
/// cross-certify one another give a search more paths than are worth trying.
const MAX_CANDIDATE_PATHS: usize = 64;

/// The certificates one build tries as the next of a path before it gives up, whether or
/// not any path reaches a trust anchor's name.
const MAX_SEARCH_STEPS: usize = 1024;

/// The longest path [`CertPathBuilder::build_vec_backed`] builds: self-issued certificates
/// are not counted by the maximum path length, and the search recurses once for each.
#[cfg(feature = "alloc")]
const MAX_BUILT_PATH_LEN: usize = 32;

/// A search in progress.
struct Search<'b, 's, 'a> {
    params: &'b PKIXBuilderParameters<'s, 'a>,
    /// Validations left.
    budget: usize,
    /// Extensions of a path left.
    steps: usize,
    /// The outcome of the path that validated, kept here so that a level of the search
    /// does not carry one.
    found: Option<Outcome<'s, 'a>>,
    /// Where each candidate path's valid policy tree is worked on, and that of the one
    /// that validated is left.
    policy_tree: &'b mut Option<PolicyTree<'a>>,
    /// Why the last candidate path was refused.
    refusal: Option<CertPathError>,
    /// The validator's `nesting`.
    nesting: usize,
}

impl<'s, 'a> Search<'_, 's, 'a> {
    fn spent(&self) -> bool {
        self.budget == 0 || self.steps == 0
    }

    /// Extends the path in `storage[..len]` towards a trust anchor, depth first, and
    /// returns the length of the first path that validates, leaving its outcome in
    /// `found`.
    fn extend(&mut self, storage: &mut [Option<Certificate<'a>>], len: usize) -> Option<usize> {
        let parameters = &self.params.parameters;
        self.steps = self.steps.checked_sub(1)?;
        let last = storage.get(len.checked_sub(1)?)?.clone()?;
        let issuer = &last.tbs().issuer;

        // A trust anchor of the issuer's name ends a candidate path.
        if parameters.trust_anchors.iter().any(|anchor| names_match(anchor.ca_name(), issuer)) {
            self.budget = self.budget.checked_sub(1)?;
            let candidate = CertPath::new_with_validated(Certs::Built(storage.get(..len)?), false);
            match validate(&candidate, parameters, self.nesting, self.policy_tree) {
                Ok(outcome) => {
                    self.found = Some(outcome);
                    return Some(len);
                }
                Err(refusal) => self.refusal = Some(refusal),
            }
        }

        // Otherwise, or if that path was refused, a certificate of the issuer's.
        let intermediates = storage
            .get(1..len)?
            .iter()
            .flatten()
            .filter(|c| !names_match(&c.tbs().issuer, &c.tbs().subject))
            .count();
        let key_identifier = authority_key_identifier(&last);
        for candidate in parameters.certificates {
            let tbs = candidate.tbs();
            let self_issued = names_match(&tbs.issuer, &tbs.subject);
            let fits = self
                .params
                .max_path_length
                .is_none_or(|max| intermediates + usize::from(!self_issued) <= max);
            let already = storage.get(..len)?.iter().flatten().any(|c| c == candidate);
            if !fits || already || !names_match(&tbs.subject, issuer) {
                continue;
            }
            // Where both certificates carry a key identifier, they have to agree.
            let identifiers = (key_identifier, subject_key_identifier(candidate));
            if matches!(identifiers, (Some(wanted), Some(found)) if wanted != found) {
                continue;
            }
            *storage.get_mut(len)? = Some(candidate.clone());
            if let Some(found) = self.extend(storage, len + 1) {
                return Some(found);
            }
            if self.spent() {
                return None;
            }
        }
        None
    }
}

fn authority_key_identifier<'a>(certificate: &Certificate<'a>) -> Option<&'a [u8]> {
    let identifier = certificate.extensions()?.authority_key_identifier().ok()??;
    Some(identifier.key_identifier?.as_bytes())
}

fn subject_key_identifier<'a>(certificate: &Certificate<'a>) -> Option<&'a [u8]> {
    Some(certificate.extensions()?.subject_key_identifier().ok()??.as_bytes())
}

/// The length of the first path that validates, in `storage`, and its outcome, with its
/// valid policy tree in `policy_tree` as [`validate`] leaves it.
pub(in crate::certpath) fn search<'s, 'a>(
    params: &PKIXBuilderParameters<'s, 'a>,
    storage: &mut [Option<Certificate<'a>>],
    nesting: usize,
    policy_tree: &mut Option<PolicyTree<'a>>,
) -> Result<(usize, Outcome<'s, 'a>), CertPathError> {
    let parameters = &params.parameters;
    let selector = parameters.target_constraints.as_ref();
    let given = selector.and_then(|selector| selector.certificate());
    let mut search = Search {
        params,
        budget: MAX_CANDIDATE_PATHS,
        steps: MAX_SEARCH_STEPS,
        found: None,
        policy_tree,
        refusal: None,
        nesting,
    };
    let mut targets = 0usize;
    let matching = parameters
        .certificates
        .iter()
        .filter(|c| given.is_none() && selector.is_none_or(|selector| selector.matches(c)));
    for target in given.into_iter().chain(matching).cloned() {
        targets += 1;
        storage.fill(None);
        let Some(first) = storage.first_mut() else { break };
        *first = Some(target);
        if let Some(len) = search.extend(storage, 1)
            && let Some(outcome) = search.found.take()
        {
            return Ok((len, outcome));
        }
        if search.spent() {
            break;
        }
    }
    Err(match search.refusal {
        Some(refusal) => refusal,
        None if targets == 0 => CertPathError::new(CertPathReason::NoTarget),
        None => CertPathError::new(CertPathReason::NoPath),
    })
}

/// Builds a certification path from a target certificate to a trust anchor out of the
/// certificates it is given, and validates it.
#[derive(Clone, Copy, Debug, Default)]
pub struct CertPathBuilder;

impl CertPathBuilder {
    /// The builder.
    pub const fn new() -> Self {
        CertPathBuilder
    }

    /// Builds a path for a target that matches the parameters' target constraints, into
    /// `storage`, which bounds its length: every path from a target towards a trust anchor
    /// is tried, depth first in the order of the certificates given, until one validates
    /// under the parameters. The search is bounded: it ends when 64 paths that reach a
    /// trust anchor's name have been refused, or when 1024 certificates have been tried as
    /// the next of a path.
    ///
    /// # Errors
    /// [`CertPathReason::NoTarget`] if no certificate matches the target constraints,
    /// [`CertPathReason::NoPath`] if no chain of issuers from a target to a trust anchor
    /// was found within the storage, the maximum path length and the search's bounds, and
    /// otherwise the refusal of the last path tried.
    pub fn build<'p, 's, 'a>(
        &self,
        params: &PKIXBuilderParameters<'s, 'a>,
        storage: &'p mut [Option<Certificate<'a>>],
    ) -> Result<PKIXCertPathBuilderResult<'p, 's, 'a>, CertPathError> {
        let mut policy_tree = None;
        let (len, outcome) = search(params, storage, 0, &mut policy_tree)?;
        let storage: &'p [Option<Certificate<'a>>] = storage;
        let built = storage.get(..len).unwrap_or(storage);
        let cert_path = CertPath::new_with_validated(Certs::Built(built), true);
        Ok(PKIXCertPathBuilderResult::new(cert_path, outcome, policy_tree))
    }

    /// As [`build`](Self::build), with the path on the heap and as long as it needs to be,
    /// up to 32 certificates.
    ///
    /// # Errors
    /// As [`build`](Self::build).
    #[cfg(feature = "alloc")]
    pub fn build_vec_backed<'s, 'a>(
        &self,
        params: &PKIXBuilderParameters<'s, 'a>,
    ) -> Result<PKIXCertPathBuilderResult<'a, 's, 'a>, CertPathError> {
        // A path has each certificate once, and the target may be the selector's own.
        let longest =
            params.parameters.certificates.len().saturating_add(1).min(MAX_BUILT_PATH_LEN);
        let mut storage = alloc::vec![None; longest];
        let mut policy_tree = None;
        let (len, outcome) = search(params, &mut storage, 0, &mut policy_tree)?;
        storage.truncate(len);
        let certificates = storage.into_iter().flatten().collect();
        let cert_path = CertPath::new_with_validated(Certs::Owned(certificates), true);
        Ok(PKIXCertPathBuilderResult::new(cert_path, outcome, policy_tree))
    }
}
