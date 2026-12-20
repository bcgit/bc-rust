//! CRL validation (RFC 5280 Section 6.3) over the CRLs the caller supplies.

use core::cell::Cell;

use crate::PKIXError;
use crate::certpath::builder;
use crate::certpath::error::CertPathReason;
use crate::certpath::names::{
    directory_name_is, general_names_match, is_issuer_with_rdn, names_match, rdns_match,
};
use crate::certpath::params::{
    PKIXBuilderParameters, PKIXParameters, TrustAnchor, X509CertSelector,
};
use crate::certpath::path::CertPath;
use crate::certpath::validator::signs_crls;
use crate::operator::AnyKeyVerifierProvider;
use crate::x509::oid::{
    ID_CE_AUTHORITY_KEY_IDENTIFIER, ID_CE_CERTIFICATE_ISSUER, ID_CE_CRL_NUMBER, ID_CE_CRL_REASONS,
    ID_CE_DELTA_CRL_INDICATOR, ID_CE_FRESHEST_CRL, ID_CE_INVALIDITY_DATE, ID_CE_ISSUER_ALT_NAME,
    ID_CE_ISSUING_DISTRIBUTION_POINT,
};
use crate::x509::{
    CRLNumber, CRLReason, Certificate, CertificateList, DistributionPoint, DistributionPointName,
    GeneralName, GeneralNames, Name, ReasonFlags, SubjectPublicKeyInfo, Time,
};

/// Section 6.3.2 (a): "the possible revocation reason values minus unspecified".
const ALL_REASONS: u16 = ReasonFlags::ALL & !ReasonFlags::unused;

/// The CRL extensions processed here; a CRL with another marked critical is not used
/// (Section 5.2). The last is a delta CRL's.
const CRL_EXTENSIONS: [crate::asn1::OID<'static>; 6] = [
    ID_CE_AUTHORITY_KEY_IDENTIFIER,
    ID_CE_ISSUER_ALT_NAME,
    ID_CE_CRL_NUMBER,
    ID_CE_ISSUING_DISTRIBUTION_POINT,
    ID_CE_FRESHEST_CRL,
    ID_CE_DELTA_CRL_INDICATOR,
];

/// How deep the validation of a CRL signer's own path may nest: that path's CRLs have to
/// be signed by a key in it.
const MAX_NESTING: usize = 1;

/// The longest path built for a CRL signer's certificate.
const MAX_SIGNER_PATH: usize = 6;

/// The paths one validation builds for CRL signers' certificates before it takes a CRL
/// whose signer is not in the path for unusable.
pub(in crate::certpath) const MAX_SIGNER_BUILDS: usize = 8;

/// The certificate whose status is asked, with the part of its path that has been
/// validated: the trust anchor and the certificates after `index`.
pub(in crate::certpath) struct Chain<'x, 's, 'a> {
    pub(in crate::certpath) cert_path: &'x CertPath<'x, 'a>,
    pub(in crate::certpath) index: usize,
    pub(in crate::certpath) trust_anchor: &'s TrustAnchor<'a>,
    pub(in crate::certpath) params: &'x PKIXParameters<'s, 'a>,
    pub(in crate::certpath) nesting: usize,
    /// The signer paths this validation may still build.
    pub(in crate::certpath) signer_builds: &'x Cell<usize>,
}

impl<'a> Chain<'_, '_, 'a> {
    fn verifies(&self, crl: &CertificateList<'_>, key: &SubjectPublicKeyInfo<'_>) -> bool {
        // As in the validator's `verify`: the provider stays where it is returned.
        let mut provider = AnyKeyVerifierProvider::from_spki(key);
        let Ok(held) = &mut provider else { return false };
        held.set_policy(self.params.verifier_policy).is_ok() && crl.verify_signature(held).is_ok()
    }

    /// Section 6.3.3 (f) and (g): the key of `crl`'s issuer that signed it, if a validated
    /// path under the same trust anchor certifies one. That is the trust anchor's key or
    /// the key of a certificate above this one in the path, as it is when a CA signs its
    /// certificates and CRLs with one key or has rolled its key over, or else the key of
    /// one of the certificates given to build from, for which a path is then built and
    /// validated. "If a key usage extension is present in the CRL issuer's certificate,
    /// verify that the cRLSign bit is set."
    ///
    /// The certificate's own key is taken only for a CRL that `delegated` says its issuer
    /// named another to issue: a CRL issuer's CRL may cover its own certificate, the
    /// certificate's issuer having chosen that. Otherwise the certificate's holder could
    /// sign the CRL that clears it.
    fn signer_of(
        &self,
        crl: &CertificateList<'a>,
        delegated: bool,
    ) -> Option<SubjectPublicKeyInfo<'a>> {
        let issuer = &crl.tbs().issuer;
        let anchor = self.trust_anchor;
        let anchor_signs = anchor.trusted_cert().is_none_or(|c| signs_crls(c) == Ok(true));
        if names_match(anchor.ca_name(), issuer)
            && anchor_signs
            && self.verifies(crl, anchor.ca_public_key())
        {
            return Some(anchor.ca_public_key().clone());
        }
        let signs = |certificate: &&Certificate<'a>| {
            names_match(&certificate.tbs().subject, issuer)
                && signs_crls(certificate) == Ok(true)
                && self.verifies(crl, &certificate.tbs().subject_public_key_info)
        };
        let key = |certificate: &Certificate<'a>| certificate.tbs().subject_public_key_info.clone();
        let first = self.index.saturating_add(usize::from(!delegated));
        let mut held = (first..self.cert_path.len()).filter_map(|i| self.cert_path.get(i));
        if let Some(certificate) = held.find(signs) {
            return Some(key(certificate));
        }
        if self.nesting >= MAX_NESTING {
            return None;
        }
        let anchors = core::slice::from_ref(anchor);
        let validated = |signer: &&Certificate<'a>| {
            if !signs(signer) || self.cert_path.certificates().any(|c| c == *signer) {
                return false;
            }
            let Some(left) = self.signer_builds.get().checked_sub(1) else { return false };
            self.signer_builds.set(left);
            let nested = PKIXParameters::new(anchors, self.params.date.clone())
                .with_certificates(self.params.certificates)
                .with_crls(self.params.crls)
                .with_use_deltas(self.params.use_deltas)
                .with_max_crl_age(self.params.max_crl_age)
                .with_verifier_policy(self.params.verifier_policy)
                .with_recognized_critical_extensions(self.params.recognized_critical_extensions);
            let selector = X509CertSelector::new().with_certificate(signer);
            let nested = PKIXBuilderParameters::new(nested, selector)
                .with_max_path_length(Some(MAX_SIGNER_PATH));
            let mut storage = [const { None }; MAX_SIGNER_PATH];
            builder::search(&nested, &mut storage, self.nesting + 1, &mut None).is_ok()
        };
        self.params.certificates.iter().find(validated).map(key)
    }
}

/// CRL numbers in order: non-negative integers in their shortest form.
fn number_bytes<'n>(number: &CRLNumber<'n>) -> (usize, &'n [u8]) {
    let bytes = number.0.as_bytes();
    let bytes = bytes.strip_prefix(&[0]).unwrap_or(bytes);
    (bytes.len(), bytes)
}

/// What a CRL's entries say of `certificate`: `None` if a critical entry extension keeps
/// the CRL from being used at all, and otherwise the reason the certificate is listed for,
/// if it is. On an indirect CRL an entry is for the issuer its certificate issuer extension
/// names, and without one (Section 5.3.3) "the certificate issuer defaults to the CRL
/// issuer" on the first entry and "is the same as that for the preceding entry" after it.
///
/// Section 6.3.3 has no test of an entry's date; this one is bc-java's
/// (`PKIXCRLValidator.isRevocationEffective`). An entry for unspecified, which one with
/// no reason code, an unknown one or one that cannot be read is, keyCompromise,
/// cACompromise or aACompromise lists the certificate whatever its revocation date: the
/// key was not to be trusted before it either. One for
/// another reason does not yet when that date is more than [`MAX_CLOCK_SKEW_SECONDS`]
/// after `date`, and one that removes the certificate from the CRL does not until its
/// date: with the allowance, an issuer's fast clock would lift a hold early.
fn lookup(
    crl: &CertificateList<'_>,
    certificate: &Certificate<'_>,
    indirect: bool,
    date: &Time,
) -> Result<Option<Option<CRLReason>>, PKIXError> {
    let issuer = &certificate.tbs().issuer;
    let serial_number = certificate.tbs().serial_number.as_bytes();
    let recognized = ENTRY_EXTENSIONS.get(..if indirect { 3 } else { 2 }).unwrap_or(&[]);
    let mut of_issuer = !indirect || names_match(&crl.tbs().issuer, issuer);
    let mut status = None;
    for entry in crl.tbs().revoked_certificates() {
        let entry = entry?;
        let extensions = entry.crl_entry_extensions.as_ref();
        if let Some(extensions) = extensions {
            if extensions.unrecognized_critical(recognized)?.is_some() {
                return Ok(None);
            }
            if indirect && let Some(names) = extensions.certificate_issuer()? {
                of_issuer = false;
                for name in names.iter() {
                    of_issuer |= directory_name_is(&name?, |name| names_match(name, issuer));
                }
            }
        }
        let of_certificate = of_issuer && entry.user_certificate.as_bytes() == serial_number;
        if status.is_none() && of_certificate {
            let reason = match extensions {
                Some(extensions) => extensions.get(&ID_CE_CRL_REASONS)?,
                None => None,
            };
            // A code that is no CRLReason revokes too (Section 5.3.1: all but removeFromCRL
            // "indicate that the specified certificate should be considered revoked"), as
            // unspecified, which is bc-java's reading. So does a value that cannot be read
            // at all: the issuer's signed CRL lists the certificate, and only why is lost.
            // A removal that cannot be read is then a revocation, which errs towards
            // refusing.
            let reason = match reason {
                Some(extension) => extension.value().unwrap_or(CRLReason::Unspecified),
                None => CRLReason::Unspecified,
            };
            let age = seconds(date) - seconds(&entry.revocation_date);
            let in_force = match reason {
                CRLReason::Unspecified
                | CRLReason::KeyCompromise
                | CRLReason::CACompromise
                | CRLReason::AACompromise => true,
                CRLReason::RemoveFromCRL => age >= 0,
                _ => age >= -MAX_CLOCK_SKEW_SECONDS,
            };
            if in_force {
                status = Some(reason);
            }
        }
    }
    Ok(Some(status))
}

/// How far after the date a CRL's `thisUpdate`, and the revocation date of an entry that
/// revokes from its date, may be: 15 minutes, for an issuer whose clock runs ahead of the
/// caller's.
const MAX_CLOCK_SKEW_SECONDS: i64 = 15 * 60;

/// The seconds to `time` from a fixed day before any [`Time`], in the proleptic Gregorian
/// calendar, for the difference of two times.
fn seconds(time: &Time) -> i64 {
    let (year, month, day, hour, minute, second) = time.fields();
    // The year from March, so that a leap day is its last, and 400 years on, a whole cycle
    // of the calendar, so that January of the year 0 is not in a negative one.
    let year = i64::from(year) + 400 - i64::from(month < 3);
    let month = (i64::from(month) + 9) % 12;
    let days =
        year * 365 + year / 4 - year / 100 + year / 400 + (month * 153 + 2) / 5 + i64::from(day)
            - 1;
    ((days * 24 + i64::from(hour)) * 60 + i64::from(minute)) * 60 + i64::from(second)
}

/// Whether the CRL can be used under `params` at all: every critical extension is
/// processed here and it is in date.
fn is_current(
    crl: &CertificateList<'_>,
    params: &PKIXParameters<'_, '_>,
) -> Result<bool, PKIXError> {
    Ok(is_processed(crl)? && is_in_date(crl, params))
}

/// Whether every critical extension of the CRL is processed here (Section 5.2).
fn is_processed(crl: &CertificateList<'_>) -> Result<bool, PKIXError> {
    Ok(match &crl.tbs().crl_extensions {
        Some(extensions) => extensions.unrecognized_critical(&CRL_EXTENSIONS)?.is_none(),
        None => true,
    })
}

/// Whether the CRL was issued by the date or within [`MAX_CLOCK_SKEW_SECONDS`] after
/// and no more than the parameters' greatest CRL age before it, and its next update has
/// not passed (Section 6.3.3 (a): past it a CRL is to be replaced, and nothing is fetched
/// here). One with no next update, which Section 5.1.2.5 requires of a CRL issuer ("the
/// behavior of clients processing CRLs that omit nextUpdate is not specified by this
/// profile"), is in date only under a greatest age, there being nothing else to bound it.
fn is_in_date(crl: &CertificateList<'_>, params: &PKIXParameters<'_, '_>) -> bool {
    let date = &params.date;
    let list = crl.tbs();
    let age = seconds(date) - seconds(&list.this_update);
    let young_enough = params
        .max_crl_age
        .is_none_or(|max| age <= i64::try_from(max.as_secs()).unwrap_or(i64::MAX));
    let not_superseded = match &list.next_update {
        Some(next) => date.fields() <= next.fields(),
        None => params.max_crl_age.is_some(),
    };
    age >= -MAX_CLOCK_SKEW_SECONDS && young_enough && not_superseded
}

/// The delta CRL among the parameters' that brings `complete` furthest up to date: one
/// that Section 5.2.4's four conditions allow to be combined with it, whose authority key
/// identifier is the same (Section 6.3.3 (c) (3)) and which `key`, the complete CRL's,
/// signed (Section 6.3.3 (h): "using the public key validated in step (f)"). A delta
/// CRL that is out of date is passed over, and so not applied; whether the critical
/// extensions of the one returned are processed is the caller's to ask.
fn delta_for<'c, 'a>(
    complete: &CertificateList<'a>,
    key: &SubjectPublicKeyInfo<'a>,
    chain: &Chain<'c, '_, 'a>,
) -> Result<Option<&'c CertificateList<'a>>, PKIXError> {
    let Some(extensions) = complete.tbs().crl_extensions.as_ref() else { return Ok(None) };
    let Some(number) = extensions.crl_number()? else { return Ok(None) };
    let scope = extensions.get(&ID_CE_ISSUING_DISTRIBUTION_POINT)?.map(|e| e.extn_value);
    let authority = extensions.get(&ID_CE_AUTHORITY_KEY_IDENTIFIER)?.map(|e| e.extn_value);
    let mut latest: Option<(&CertificateList<'a>, CRLNumber<'a>)> = None;
    for delta in chain.params.crls {
        // One that does not decode is passed over, as it is as a complete CRL.
        let combines = || -> Result<Option<CRLNumber<'a>>, PKIXError> {
            let Some(of_delta) = delta.tbs().crl_extensions.as_ref() else { return Ok(None) };
            let (Some(base), Some(delta_number)) =
                (of_delta.delta_crl_indicator()?, of_delta.crl_number()?)
            else {
                return Ok(None);
            };
            let same = names_match(&delta.tbs().issuer, &complete.tbs().issuer)
                && of_delta.get(&ID_CE_ISSUING_DISTRIBUTION_POINT)?.map(|e| e.extn_value) == scope
                && of_delta.get(&ID_CE_AUTHORITY_KEY_IDENTIFIER)?.map(|e| e.extn_value)
                    == authority
                && number_bytes(&number) >= number_bytes(&base)
                && number_bytes(&number) < number_bytes(&delta_number);
            Ok((same && is_in_date(delta, chain.params)).then_some(delta_number))
        };
        let Ok(Some(delta_number)) = combines() else { continue };
        let later =
            latest.as_ref().is_none_or(|(_, n)| number_bytes(&delta_number) > number_bytes(n));
        if later && chain.verifies(delta, key) {
            latest = Some((delta, delta_number));
        }
    }
    Ok(latest.map(|(delta, _)| delta))
}

/// The CRL entry extensions processed here; a CRL with another marked critical on any
/// entry is not used (Section 5.3). The last is processed on an indirect CRL only.
const ENTRY_EXTENSIONS: [crate::asn1::OID<'static>; 3] =
    [ID_CE_CRL_REASONS, ID_CE_INVALIDITY_DATE, ID_CE_CERTIFICATE_ISSUER];

/// What one CRL says of a certificate.
enum Finding {
    /// Nothing: it is not for this certificate or this distribution point, is out of
    /// date, does not verify, or cannot be processed.
    Unusable,
    /// The certificate is not on it, for these reasons.
    Covers(u16),
    /// The certificate is on it.
    Revoked(CRLReason),
}

/// Whether a name of the CRL's issuing distribution point is a name of the certificate's
/// distribution point (Section 6.3.3 (b) (2) (i)), a relative name being relative to
/// `issuer`, which issued both.
fn point_names_match(
    a: &DistributionPointName<'_>,
    b: &DistributionPointName<'_>,
    issuer: &Name<'_>,
) -> bool {
    use DistributionPointName::{FullName, NameRelativeToCRLIssuer};
    let full_has = |names: &GeneralNames<'_>, rdn| {
        names
            .iter()
            .flatten()
            .any(|name| directory_name_is(&name, |name| is_issuer_with_rdn(name, issuer, rdn)))
    };
    match (a, b) {
        (FullName(a), FullName(b)) => {
            a.iter().flatten().any(|x| b.iter().flatten().any(|y| general_names_match(&x, &y)))
        }
        (NameRelativeToCRLIssuer(a), NameRelativeToCRLIssuer(b)) => rdns_match(a, b),
        (FullName(names), NameRelativeToCRLIssuer(rdn))
        | (NameRelativeToCRLIssuer(rdn), FullName(names)) => full_has(names, rdn),
    }
}

/// The same against the distribution point assumed for a CRL that no distribution point
/// of the certificate names: "the sequence of names in fullName is generated from the
/// certificate issuer field as well as the certificate issuerAltName extension".
fn assumed_point_matches(
    name: &DistributionPointName<'_>,
    certificate: &Certificate<'_>,
) -> Result<bool, PKIXError> {
    let issuer = &certificate.tbs().issuer;
    let alt_names = match certificate.extensions() {
        Some(extensions) => extensions.issuer_alt_name()?,
        None => None,
    };
    let of_issuer = |candidate: &GeneralName<'_>| match name {
        DistributionPointName::FullName(names) => {
            names.iter().flatten().any(|name| general_names_match(&name, candidate))
        }
        DistributionPointName::NameRelativeToCRLIssuer(rdn) => {
            directory_name_is(candidate, |name| is_issuer_with_rdn(name, issuer, rdn))
        }
    };
    Ok(of_issuer(&GeneralName::DirectoryName(issuer.clone()))
        || alt_names.is_some_and(|names| names.iter().flatten().any(|name| of_issuer(&name))))
}

/// Section 6.3.3 (b) to (k) for one complete CRL and one distribution point of the
/// certificate, or with `point` absent the assumed one. `reasons_mask` is what the CRLs
/// before it covered.
fn examine<'a>(
    crl: &CertificateList<'a>,
    point: Option<&DistributionPoint<'_>>,
    certificate: &Certificate<'_>,
    is_ca: bool,
    reasons_mask: u16,
    chain: &Chain<'_, '_, 'a>,
) -> Result<Finding, PKIXError> {
    let list = crl.tbs();
    let extensions = list.crl_extensions.as_ref();
    let is_delta = match extensions {
        Some(extensions) => extensions.delta_crl_indicator()?.is_some(),
        None => false,
    };
    if is_delta || !is_current(crl, chain.params)? {
        return Ok(Finding::Unusable);
    }
    let scope = match extensions {
        Some(extensions) => extensions.issuing_distribution_point()?,
        None => None,
    };
    let indirect = scope.as_ref().is_some_and(|scope| scope.indirect_crl);
    // (b) (1): "If the DP includes cRLIssuer, then verify that the issuer field in the
    // complete CRL matches cRLIssuer in the DP and that the complete CRL contains an
    // issuing distribution point extension with the indirectCRL boolean asserted.
    // Otherwise, verify that the CRL issuer matches the certificate issuer."
    let issuer = &certificate.tbs().issuer;
    let crl_issuer = point.and_then(|point| point.crl_issuer.as_ref());
    let issued_for = match crl_issuer {
        Some(names) => {
            indirect
                && names
                    .iter()
                    .flatten()
                    .any(|name| directory_name_is(&name, |name| names_match(name, &list.issuer)))
        }
        None => names_match(&list.issuer, issuer),
    };
    if !issued_for {
        return Ok(Finding::Unusable);
    }
    // (b) (2)
    if let Some(scope) = &scope {
        if let Some(name) = &scope.distribution_point {
            let named = match point {
                Some(point) => match (&point.distribution_point, crl_issuer) {
                    (Some(of_point), _) => point_names_match(name, of_point, &list.issuer),
                    (None, Some(names)) => {
                        let names = DistributionPointName::FullName(names.clone());
                        point_names_match(name, &names, &list.issuer)
                    }
                    (None, None) => false,
                },
                None => assumed_point_matches(name, certificate)?,
            };
            if !named {
                return Ok(Finding::Unusable);
            }
        }
        if (scope.only_contains_user_certs && is_ca)
            || (scope.only_contains_ca_certs && !is_ca)
            || scope.only_contains_attribute_certs
        {
            return Ok(Finding::Unusable);
        }
    }
    // (d) and (e)
    let of_scope = scope.as_ref().and_then(|scope| scope.only_some_reasons.as_ref());
    let of_point = point.and_then(|point| point.reasons.as_ref());
    let interim = match (of_scope, of_point) {
        (Some(scope), Some(point)) => scope.bits() & point.bits(),
        (Some(reasons), None) | (None, Some(reasons)) => reasons.bits(),
        (None, None) => ALL_REASONS,
    } & ALL_REASONS;
    // A CRL that covers no reason the ones before it did not is still searched: the
    // certificate may be on it.
    let adds = interim & !reasons_mask != 0;
    // (f) and (g)
    let Some(key) = chain.signer_of(crl, crl_issuer.is_some()) else {
        return Ok(Finding::Unusable);
    };
    // (c), (h) and (i): the delta CRL first, when one is given and they are applied. One
    // with a critical extension that is not processed, its own or an entry's, may list the
    // certificate and cannot be read, so the complete CRL is not used without it
    // (Sections 5.2 and 5.3: the application "MUST NOT use that CRL").
    let mut status = None;
    if chain.params.use_deltas
        && let Some(delta) = delta_for(crl, &key, chain)?
    {
        if !is_processed(delta)? {
            return Ok(Finding::Unusable);
        }
        let Some(listed) = lookup(delta, certificate, indirect, &chain.params.date)? else {
            return Ok(Finding::Unusable);
        };
        status = listed;
    }
    // (j): "If (cert_status is UNREVOKED), then search for the certificate on the
    // complete CRL."
    if status.is_none() {
        let Some(listed) = lookup(crl, certificate, indirect, &chain.params.date)? else {
            return Ok(Finding::Unusable);
        };
        status = listed;
    }
    // (k): "If (cert_status is removeFromCRL), then set cert_status to UNREVOKED."
    Ok(match status {
        Some(reason) if reason != CRLReason::RemoveFromCRL => Finding::Revoked(reason),
        _ if adds => Finding::Covers(interim),
        _ => Finding::Unusable,
    })
}

/// The revocation status of the certificate at `chain.index` from the CRLs of the
/// parameters (Section 6.3.3).
///
/// # Errors
/// [`CertPathReason::Revoked`], and [`CertPathReason::UndeterminedRevocationStatus`] when
/// the CRLs that could be used do not cover every reason.
pub(in crate::certpath) fn check(chain: &Chain<'_, '_, '_>) -> Result<(), CertPathReason> {
    let malformed = CertPathReason::Malformed;
    let Some(certificate) = chain.cert_path.get(chain.index) else {
        return Err(CertPathReason::EmptyPath);
    };
    let extensions = certificate.extensions();
    let is_ca = match extensions {
        Some(extensions) => {
            extensions.basic_constraints().map_err(malformed)?.is_some_and(|basic| basic.is_ca())
        }
        None => false,
    };
    let points = match extensions {
        Some(extensions) => extensions.crl_distribution_points().map_err(malformed)?,
        None => None,
    };
    let mut reasons_mask = 0;
    let mut examine_all = |point: Option<&DistributionPoint<'_>>| {
        // Every CRL is examined, whatever the ones before it covered, so that a CRL the
        // certificate is on is found wherever it is among them.
        for crl in chain.params.crls {
            // A CRL that does not decode says nothing, as one that does not verify.
            match examine(crl, point, certificate, is_ca, reasons_mask, chain) {
                Ok(Finding::Revoked(reason)) => return Err(CertPathReason::Revoked(reason)),
                Ok(Finding::Covers(interim)) => reasons_mask |= interim,
                Ok(Finding::Unusable) | Err(_) => {}
            }
        }
        Ok(())
    };
    for point in points.iter().flat_map(|points| points.iter()) {
        let point = point.map_err(|e| malformed(e.into()))?;
        examine_all(Some(&point))?;
    }
    examine_all(None)?;
    if reasons_mask == ALL_REASONS {
        Ok(())
    } else {
        Err(CertPathReason::UndeterminedRevocationStatus)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `seconds` is private and has known answers: days between dates, through the
    /// calendar's leap year rules and the first and last years a `Time` holds.
    #[test]
    fn seconds_counts_the_calendars_days() {
        const DAY: i64 = 24 * 60 * 60;
        let at = |year, month, day| seconds(&Time::from_date(year, month, day).unwrap());
        // 1900 and 2100 are not leap years; 2000 and 2400 are.
        for (year, february) in
            [(1900, 28), (2000, 29), (2023, 28), (2024, 29), (2100, 28), (2400, 29)]
        {
            assert_eq!(at(year, 3, 1) - at(year, 2, 1), february * DAY, "{year}");
            assert_eq!(at(year + 1, 1, 1) - at(year, 1, 1), (337 + february) * DAY, "{year}");
        }
        // The Unix epoch to 2000-01-01, and the 146097 days of 400 years.
        assert_eq!(at(2000, 1, 1) - at(1970, 1, 1), 10957 * DAY);
        assert_eq!(at(2400, 1, 1) - at(2000, 1, 1), 146_097 * DAY);
        // The year 0 is a leap year, and nothing is before its first day.
        assert_eq!(at(0, 1, 1), at(0, 1, 2) - DAY);
        assert_eq!(at(0, 3, 1) - at(0, 2, 28), 2 * DAY);
        assert_eq!(at(1, 1, 1) - at(0, 1, 1), 366 * DAY);
        assert_eq!(at(9999, 12, 31) - at(0, 1, 1), (3_652_425 - 1) * DAY);
        let time = Time::new(2027, 6, 15, 12, 20, 30).unwrap();
        assert_eq!(seconds(&time) - at(2027, 6, 15), (12 * 60 + 20) * 60 + 30);
    }
}
