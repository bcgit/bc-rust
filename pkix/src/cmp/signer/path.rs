//! A signed message, its sender and the sender's certification path checked together.

use crate::certpath::{CertPath, CertPathValidator, PKIXParameters};
use crate::cmp::error::CMPError;
use crate::cmp::message::PKIMessage;
use crate::cmp::status::PKIFailureInfo;
use crate::operator::AnyKeyVerifierProvider;
use crate::x509::{Certificate, KeyUsage};

impl<'a> PKIMessage<'a> {
    /// Checks that the message is signed by its `sender`, with a certificate that is valid under
    /// `params`, and returns that certificate: the first in `extraCerts`, from which, the other
    /// certificates there and those in `params` a path is built to one of the trust anchors. All
    /// of this holds, or there is an error (RFC 9483 Section 3.5):
    ///
    /// * `sender` is the certificate's subject, which is not empty, and `senderKID` its subject
    ///   key identifier, as [`check_header_names`](Self::check_header_names) has it;
    /// * the certificate's key usage, if it has one, has `digitalSignature`;
    /// * the signature is by the certificate's key, under `params`' verifier policy;
    /// * the path validates at `params`' date, with the revocation status of every certificate, by
    ///   the CRLs in `params`, unless that is turned off there, and the certificate meets
    ///   `params`' target constraints, if any.
    ///
    /// **What it does not show**:
    ///
    /// * that the sender may do what the message asks: a certificate of the trusted CA is enough
    ///   here. Compare the certificate with the one that is expected, or ask for an extended key
    ///   usage such as `id-kp-cmcRA` in the target constraints
    ///   ([`X509CertSelector::with_extended_key_usage`](crate::certpath::X509CertSelector::with_extended_key_usage));
    /// * that the message is new, and of this operation, which
    ///   [`Transaction::accept`](crate::cmp::lightweight::Transaction::accept) is for, or that its
    ///   `messageTime` is near;
    /// * anything about the rest of `extraCerts`, or the possession of a requested key.
    ///
    /// **A server bounds the length of a message, or the number of its `extraCerts`, first**: whoever
    /// sends one chooses the certificates that the path is looked for among, and the search, within
    /// the limits of [`CertPathBuilder`](crate::certpath::CertPathBuilder), can take about a second
    /// for some thirty that look alike.
    ///
    /// # Errors
    /// [`CMPError::NotProtected`] without protection; [`CMPError::Validation`] with
    /// `wrongIntegrity` for a MAC, `badMessageCheck` for a header that names another certificate
    /// and `signerNotTrusted` for no certificate, a key usage without `digitalSignature` and target
    /// constraints that are not met; [`CMPError::SignerPath`] for a path that is not valid, or
    /// none; and the others of [`verify_signature`](Self::verify_signature). A message without
    /// `extraCerts`, which the later ones of an operation may be, goes to
    /// [`verify_signed_by_sender_with`](Self::verify_signed_by_sender_with), with the certificate
    /// that an earlier one brought.
    #[cfg(feature = "alloc")]
    pub fn verify_signed_by_sender(
        &self,
        params: &PKIXParameters<'_, '_>,
    ) -> Result<Certificate<'a>, CMPError> {
        use crate::certpath::{CertPathBuilder, PKIXBuilderParameters};
        self.check_signed()?;
        let Some(certificate) = self.protection_certificate()? else {
            return Err(not_trusted("no protection certificate"));
        };
        let selector = params.target_constraints().cloned().unwrap_or_default();
        // The builder is told which certificate the target is, in place of one the caller's
        // constraints may name.
        if !selector.matches(&certificate) {
            return Err(not_trusted("the protection certificate is not one that is expected"));
        }
        self.check_signature_by(&certificate, params)?;
        let mut pool = alloc::vec::Vec::new();
        for other in self.extra_certs.iter().flat_map(|certificates| certificates.iter()).skip(1) {
            pool.push(other?);
        }
        pool.extend_from_slice(params.certificates());
        let params = params.clone().with_certificates(&pool);
        let params = PKIXBuilderParameters::new(params, selector.with_certificate(&certificate));
        CertPathBuilder::new().build_vec_backed(&params).map_err(CMPError::SignerPath)?;
        Ok(certificate)
    }

    /// As `verify_signed_by_sender`, with the certification path given: its target is the
    /// protection certificate, and `extraCerts` is not looked at. It is for a message that brings
    /// no certificate, and allocates nothing.
    ///
    /// # Errors
    /// Those of `verify_signed_by_sender`.
    pub fn verify_signed_by_sender_with<'c>(
        &self,
        cert_path: &CertPath<'_, 'c>,
        params: &PKIXParameters<'_, 'c>,
    ) -> Result<(), CMPError> {
        self.check_signed()?;
        let Some(certificate) = cert_path.target() else {
            return Err(not_trusted("no protection certificate"));
        };
        self.check_signature_by(certificate, params)?;
        CertPathValidator::new().validate(cert_path, params).map_err(CMPError::SignerPath)?;
        Ok(())
    }

    /// That there is protection, and that it is no MAC.
    fn check_signed(&self) -> Result<(), CMPError> {
        if self.is_mac_protected()? {
            return Err(CMPError::Validation {
                fail_info: PKIFailureInfo::wrongIntegrity,
                what: "protected by a MAC and not a signature",
            });
        }
        Ok(())
    }

    /// The header, the key usage and the signature, against `certificate`.
    fn check_signature_by(
        &self,
        certificate: &Certificate<'_>,
        params: &PKIXParameters<'_, '_>,
    ) -> Result<(), CMPError> {
        self.check_header_names(certificate)?;
        if !certificate.key_usage_allows(KeyUsage::digitalSignature)? {
            return Err(not_trusted("the protection certificate's key is not for signatures"));
        }
        let mut provider = AnyKeyVerifierProvider::from_certificate(certificate);
        let Ok(held) = &mut provider else {
            return Ok(provider.map(drop)?);
        };
        held.set_policy(*params.verifier_policy())?;
        self.verify_signature(held)
    }
}

const fn not_trusted(what: &'static str) -> CMPError {
    CMPError::Validation { fail_info: PKIFailureInfo::signerNotTrusted, what }
}
