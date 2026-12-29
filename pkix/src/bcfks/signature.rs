//! A store whose integrity check is a signature.

use crate::PKIXError;
#[cfg(any(feature = "ecdsa", feature = "rsa"))]
use crate::bcfks::reader::ENTRY;
use crate::bcfks::{
    BCFKSError, Certificates, ObjectStore, ObjectStoreIntegrityCheck, SignatureCheck,
    VerifiedObjectStore,
};
#[cfg(any(feature = "ecdsa", feature = "rsa"))]
use crate::operator::AnyKeyVerifierProvider;
use crate::operator::{ContentVerifier, ContentVerifierProvider};
#[cfg(any(feature = "ecdsa", feature = "rsa"))]
use crate::x509::Certificate;
use crate::x509::oid::{ECDSA_WITH_SHA512, SHA512_WITH_RSA_ENCRYPTION};

impl<'a> ObjectStore<'a> {
    /// The certificates the store's signature came with, the signer's first, if it is
    /// signed and has any. Nothing vouches for them: they are outside what is signed.
    pub fn signature_certificates(&self) -> Option<Certificates<'a>> {
        match &self.integrity_check {
            ObjectStoreIntegrityCheck::Signature(check) => {
                check.certificates.as_ref().map(Certificates::new)
            }
            ObjectStoreIntegrityCheck::Mac(_) => None,
        }
    }

    /// Verifies the store's signature with `provider`, over the store's data as encoded.
    /// The signature is ECDSA's or RSA's of PKCS #1 v1.5, with SHA-512; the key is the
    /// caller's, and any certificates in the store are not looked at.
    ///
    /// # Errors
    /// [`BCFKSError::IntegrityCheckMismatch`] if the store has a MAC, and as
    /// [`BCFKSError::PKIX`]: [`PKIXError::AlgorithmMismatch`] for another algorithm or
    /// one `provider` does not verify, [`PKIXError::UnusedBitsInSignature`], and
    /// [`PKIXError::Signature`] if the signature does not verify.
    pub fn verify_signature<P: ContentVerifierProvider>(
        &self,
        provider: &P,
    ) -> Result<VerifiedObjectStore<'a>, BCFKSError> {
        let check = self.signature_check()?;
        let algorithm = &check.signature_algorithm;
        if algorithm.algorithm != ECDSA_WITH_SHA512
            && algorithm.algorithm != SHA512_WITH_RSA_ENCRYPTION
        {
            return Err(PKIXError::AlgorithmMismatch.into());
        }
        if check.signature_value.unused_bits() != 0 {
            return Err(PKIXError::UnusedBitsInSignature.into());
        }
        let mut verifier = provider.verifier(algorithm, check.signature_value.data())?;
        verifier.do_update(self.store_data.raw());
        verifier.do_verify_final()?;
        self.verified(algorithm, false)
    }

    /// Verifies the store's signature with the key of the first of the certificates it
    /// came with, once `accept` has accepted them. Whether a store signed under those
    /// certificates is to be trusted is what `accept` decides, by validating the chain to
    /// an anchor of the caller's, say: the store offers no reason to.
    ///
    /// # Errors
    /// Those of [`verify_signature`](Self::verify_signature);
    /// [`BCFKSError::NoCertificates`] if the signature came with none;
    /// [`BCFKSError::CertificatesNotAccepted`] if `accept` returns `false`; and what
    /// [`AnyKeyVerifierProvider::from_certificate`] refuses of the signer's.
    #[cfg(any(feature = "ecdsa", feature = "rsa"))]
    pub fn verify_signature_with_certificates(
        &self,
        accept: impl FnOnce(&Certificates<'a>) -> bool,
    ) -> Result<VerifiedObjectStore<'a>, BCFKSError> {
        self.signature_check()?;
        let certificates = self.signature_certificates().ok_or(BCFKSError::NoCertificates)?;
        let signer = certificates.iter_der().next().ok_or(BCFKSError::NoCertificates)??;
        if !accept(&certificates) {
            return Err(BCFKSError::CertificatesNotAccepted);
        }
        let signer = Certificate::from_ber_with(signer, &ENTRY)?;
        self.verify_signature(&AnyKeyVerifierProvider::from_certificate(&signer)?)
    }

    fn signature_check(&self) -> Result<&SignatureCheck<'a>, BCFKSError> {
        match &self.integrity_check {
            ObjectStoreIntegrityCheck::Signature(check) => Ok(check),
            ObjectStoreIntegrityCheck::Mac(_) => Err(BCFKSError::IntegrityCheckMismatch),
        }
    }
}
