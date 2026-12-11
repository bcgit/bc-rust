//! Verifying a signer, RFC 5652 Sections 5.4 and 5.6.

use crate::PkixError;
use crate::asn1::Oid;
use crate::operator::oid::ID_SHA1;
use crate::operator::{ContentVerifier, ContentVerifierProvider, MAX_DIGEST_LEN, digest_as};
use crate::x509::{AlgorithmIdentifier, oid as x509_oid};
use bouncycastle_core::traits::{AlgorithmOID, HashAlgParams, HashOneShot};

use crate::cms::error::CmsError;
use crate::cms::pkcs1;
use crate::cms::signed_data::{SignedData, SignerInfo};

impl SignedData<'_> {
    /// Verifies `signer`, one of this message's, over the content the message carries, with
    /// this message's content type, as [`SignerInfo::verify`] does, with the digest the
    /// provider computes for the signer's `digestAlgorithm`
    /// ([`ContentVerifierProvider::content_digest_out`]): the algorithm's own for a
    /// [`KeyVerifierProvider`](crate::operator::KeyVerifierProvider), another through
    /// [`WithDigest`](crate::operator::WithDigest) over it.
    ///
    /// # Errors
    /// [`CmsError::NoEncapsulatedContent`] if the signature is external, for which
    /// [`verify_signer_detached`](Self::verify_signer_detached) is the call, and otherwise
    /// as [`SignerInfo::verify`]; [`CmsError::DigestAlgorithmMismatch`] is the signer
    /// naming a digest the provider does not accept.
    pub fn verify_signer<P>(&self, signer: &SignerInfo<'_>, provider: &P) -> Result<(), CmsError>
    where
        P: ContentVerifierProvider,
    {
        let content = self.content().ok_or(CmsError::NoEncapsulatedContent)?;
        signer.verify_with(
            &self.encap_content_info.e_content_type,
            content,
            provider,
            |algorithm, out| {
                signer.check_sha1_digest()?;
                provider.content_digest_out(algorithm, content, out).map_err(digest_refused)
            },
        )
    }

    /// Verifies `signer`, one of this message's, over `content` held outside the message
    /// (RFC 5652 Section 5.2), with this message's content type and the provider's digest for the signer.
    ///
    /// # Errors
    /// [`CmsError::ContentNotDetached`] if the message carries its content, and otherwise as
    /// [`verify_signer`](Self::verify_signer).
    pub fn verify_signer_detached<P>(
        &self,
        signer: &SignerInfo<'_>,
        content: &[u8],
        provider: &P,
    ) -> Result<(), CmsError>
    where
        P: ContentVerifierProvider,
    {
        if self.content().is_some() {
            return Err(CmsError::ContentNotDetached);
        }
        signer.verify_with(
            &self.encap_content_info.e_content_type,
            content,
            provider,
            |algorithm, out| {
                signer.check_sha1_digest()?;
                provider.content_digest_out(algorithm, content, out).map_err(digest_refused)
            },
        )
    }
}

impl SignerInfo<'_> {
    /// Verifies this signer over `content`, the octets of the encapsulated content (given by
    /// the caller, since it may be external), with a verifier from `provider`, which holds
    /// the key the caller trusts, and `H` the digest algorithm the signer names.
    ///
    /// With signed attributes (RFC 5652 Section 5.6): the content-type attribute must equal
    /// `e_content_type`, the message-digest attribute must equal `H(content)` recomputed
    /// here, `digestAlgorithm` must be `H`'s identifier with absent or NULL parameters, and
    /// the signature is checked over the DER encoding of the attributes under the `SET` tag
    /// (Section 5.4): their DER form if the message has them in another encoding, and
    /// failing that, for a provider that
    /// [accepts it](ContentVerifierProvider::accepts_signed_as_read), the encoding they
    /// have. Without signed attributes, the signature is checked over `content`.
    /// `signatureAlgorithm` must be one the provider serves, which reads the value in that
    /// algorithm's form (RFC 3279's DER for ECDSA, raw for ML-DSA).
    /// `rsaEncryption` there, which names RSASSA-PKCS1-v1_5 "regardless of the message digest
    /// algorithm employed" (RFC 3370 Section 3.2), is served as the `sha*WithRSAEncryption`
    /// of the signer's `digestAlgorithm`.
    ///
    /// Nothing about the signer's certificate is checked: which key to trust is the caller's
    /// decision.
    ///
    /// # Errors
    /// [`CmsError::SignatureAlgorithmMismatch`], [`CmsError::ContentTypeMismatch`],
    /// [`CmsError::DigestAlgorithmMismatch`], [`CmsError::MessageDigestMismatch`], the
    /// attribute errors of [`SignedAttributes`](crate::cms::SignedAttributes), and
    /// [`CmsError::Signature`] when the value is not the algorithm's form or does not verify.
    pub fn verify<H, P>(
        &self,
        e_content_type: &Oid<'_>,
        content: &[u8],
        provider: &P,
    ) -> Result<(), CmsError>
    where
        H: HashOneShot + HashAlgParams + AlgorithmOID,
        P: ContentVerifierProvider,
    {
        self.verify_with(e_content_type, content, provider, |algorithm, out| {
            digest_as::<H>(algorithm, content, out).map_err(digest_refused)
        })
    }

    /// [`verify`](Self::verify) with the content's digest from `content_digest`, which is
    /// given the signer's `digestAlgorithm`.
    /// Verifies this signer over content whose digest under `digest_algorithm` the caller
    /// computed, as it does for content read a piece at a time: the checks of
    /// [`verify`](Self::verify), with the digest compared and not recomputed.
    ///
    /// # Errors
    /// [`CmsError::DigestAlgorithmMismatch`] if `digest_algorithm` is not the signer's,
    /// [`CmsError::NoSignedAttributes`] for a signer whose signature is over the content
    /// itself, and those of [`verify`](Self::verify).
    pub fn verify_digest<P: ContentVerifierProvider>(
        &self,
        e_content_type: &Oid<'_>,
        digest_algorithm: &Oid<'_>,
        digest: &[u8],
        provider: &P,
    ) -> Result<(), CmsError> {
        if self.digest_algorithm.algorithm != *digest_algorithm {
            return Err(CmsError::DigestAlgorithmMismatch);
        }
        if self.signed_attrs.is_none() {
            return Err(CmsError::NoSignedAttributes);
        }
        self.verify_with(e_content_type, &[], provider, |_, out| {
            let slot = out.get_mut(..digest.len()).ok_or(CmsError::MessageDigestMismatch)?;
            slot.copy_from_slice(digest);
            Ok(digest.len())
        })
    }

    /// A provider that accepts SHA-1 as a content digest does so for
    /// `sha-1WithRSAEncryption`, which a signer names as that or as `rsaEncryption`: a
    /// signature over a stronger hash does not take a SHA-1 digest of the content.
    ///
    /// # Errors
    /// [`CmsError::DigestAlgorithmMismatch`].
    pub(in crate::cms) fn check_sha1_digest(&self) -> Result<(), CmsError> {
        let signature = &self.signature_algorithm.algorithm;
        if self.digest_algorithm.algorithm == ID_SHA1
            && *signature != x509_oid::SHA1_WITH_RSA_ENCRYPTION
            && *signature != x509_oid::RSA_ENCRYPTION
        {
            return Err(CmsError::DigestAlgorithmMismatch);
        }
        Ok(())
    }

    pub(in crate::cms) fn verify_with<P: ContentVerifierProvider>(
        &self,
        e_content_type: &Oid<'_>,
        content: &[u8],
        provider: &P,
        content_digest: impl FnOnce(
            &AlgorithmIdentifier<'_>,
            &mut [u8; MAX_DIGEST_LEN],
        ) -> Result<usize, CmsError>,
    ) -> Result<(), CmsError> {
        let combined = pkcs1::with_digest(&self.signature_algorithm, &self.digest_algorithm)?;
        let algorithm = combined.as_ref().unwrap_or(&self.signature_algorithm);
        let mut verifier = provider.verifier(algorithm).map_err(|e| match e {
            PkixError::AlgorithmMismatch => CmsError::SignatureAlgorithmMismatch,
            e => e.into(),
        })?;

        let Some(attributes) = &self.signed_attrs else {
            // Section 5.4: with no signed attributes, the content itself is what is signed.
            verifier.do_update(content);
            verifier.do_verify_final(self.signature.as_bytes())?;
            return Ok(());
        };

        // Section 5.6: the content-type attribute "MUST match the SignedData
        // encapContentInfo eContentType value".
        if attributes.content_type()? != *e_content_type {
            return Err(CmsError::ContentTypeMismatch);
        }
        // "The recipient MUST NOT rely on any message digest values computed by the
        // originator": the digest of the content is recomputed and compared.
        let mut digest = [0u8; MAX_DIGEST_LEN];
        let digest_len = content_digest(&self.digest_algorithm, &mut digest)?;
        if attributes.message_digest()?.as_bytes() != digest.get(..digest_len).unwrap_or(&[]) {
            return Err(CmsError::MessageDigestMismatch);
        }
        // Section 5.4: the signature covers the DER encoding of the attributes under the
        // SET tag, which the verifier is streamed, so no buffer is needed.
        let value = self.signature.as_bytes();
        let over_der = attributes
            .write_der_for_signature(&mut |piece| verifier.do_update(piece))
            .and_then(|()| Ok(verifier.do_verify_final(value)?));
        if over_der.is_ok() || attributes.is_der_form() || !provider.accepts_signed_as_read() {
            return over_der;
        }
        // A signer that wrote another encoding and signed that.
        let mut verifier = provider.verifier(algorithm).map_err(|e| match e {
            PkixError::AlgorithmMismatch => CmsError::SignatureAlgorithmMismatch,
            e => e.into(),
        })?;
        for piece in attributes.as_read_for_signature() {
            verifier.do_update(piece);
        }
        Ok(verifier.do_verify_final(value)?)
    }
}

/// A provider's refusal of the signer's digest algorithm, as this module reports it.
pub(in crate::cms) fn digest_refused(e: PkixError) -> CmsError {
    match e {
        PkixError::AlgorithmMismatch => CmsError::DigestAlgorithmMismatch,
        e => e.into(),
    }
}
