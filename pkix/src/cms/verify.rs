//! Verifying a signer, RFC 5652 Sections 5.4 and 5.6.

use crate::PKIXError;
use crate::asn1::{Asn1, Config, OID};
use crate::operator::oid::ID_SHA1;
use crate::operator::{ContentVerifier, ContentVerifierProvider, MAX_DIGEST_LEN, digest_as};
use crate::x509::{AlgorithmIdentifier, AlgorithmParameters, oid as x509_oid};
use bouncycastle_core::traits::{AlgorithmOID, HashAlgParams, HashOneShot};

use crate::cms::error::CMSError;
use crate::cms::oid::{ID_AA_CMS_ALGORITHM_PROTECTION, ID_DATA};
use crate::cms::pkcs1;
use crate::cms::signed_data::{SignedAttributes, SignedData, SignerInfo};

impl SignedData<'_> {
    /// Verifies `signer`, one of this message's, over the content the message carries, with
    /// this message's content type, as [`SignerInfo::verify`] does, with the digest the
    /// provider computes for the signer's `digestAlgorithm`
    /// ([`ContentVerifierProvider::content_digest_out`]): the algorithm's own for a
    /// [`KeyVerifierProvider`](crate::operator::KeyVerifierProvider), another through
    /// [`WithDigest`](crate::operator::WithDigest) over it.
    ///
    /// # Errors
    /// [`CMSError::NoEncapsulatedContent`] if the signature is external, for which
    /// [`verify_signer_detached`](Self::verify_signer_detached) is the call, and otherwise
    /// as [`SignerInfo::verify`]; [`CMSError::DigestAlgorithmMismatch`] is the signer
    /// naming a digest the provider does not accept.
    pub fn verify_signer<P>(&self, signer: &SignerInfo<'_>, provider: &P) -> Result<(), CMSError>
    where
        P: ContentVerifierProvider,
    {
        let content = self.content().ok_or(CMSError::NoEncapsulatedContent)?;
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
    /// [`CMSError::ContentNotDetached`] if the message carries its content, and otherwise as
    /// [`verify_signer`](Self::verify_signer).
    pub fn verify_signer_detached<P>(
        &self,
        signer: &SignerInfo<'_>,
        content: &[u8],
        provider: &P,
    ) -> Result<(), CMSError>
    where
        P: ContentVerifierProvider,
    {
        if self.content().is_some() {
            return Err(CMSError::ContentNotDetached);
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
    /// have. Without signed attributes, which only `id-data` content may be (Section 5.3), the
    /// signature is checked over `content`, and `digestAlgorithm` must be `H`'s identifier
    /// all the same, except under ML-DSA and SLH-DSA, where it is not looked at. `H` is the
    /// caller's choice: under an HSS key it is not checked here to be the hash function of
    /// the key's tree, as RFC 9708 Section 5 has it.
    /// `signatureAlgorithm` must be one the provider serves, which reads the value in that
    /// algorithm's form (RFC 3279's DER for ECDSA, raw for ML-DSA). A CMS algorithm
    /// protection attribute among them (RFC 6211) must name the signer's `digestAlgorithm`
    /// and `signatureAlgorithm`.
    /// `rsaEncryption` there, which names RSASSA-PKCS1-v1_5 "regardless of the message digest
    /// algorithm employed" (RFC 3370 Section 3.2), is served as the `sha*WithRSAEncryption`
    /// of the signer's `digestAlgorithm`.
    ///
    /// Nothing about the signer's certificate is checked: which key to trust is the caller's
    /// decision.
    ///
    /// # Errors
    /// [`CMSError::SignatureAlgorithmMismatch`], [`CMSError::ContentTypeMismatch`],
    /// [`CMSError::DigestAlgorithmMismatch`], [`CMSError::MessageDigestMismatch`],
    /// [`CMSError::AlgorithmProtectionMismatch`], [`CMSError::NoSignedAttributes`] for a
    /// signer without them over content that is not `id-data`, the
    /// attribute errors of [`SignedAttributes`](crate::cms::SignedAttributes), and
    /// [`CMSError::Signature`] when the value is not the algorithm's form or does not verify.
    pub fn verify<H, P>(
        &self,
        e_content_type: &OID<'_>,
        content: &[u8],
        provider: &P,
    ) -> Result<(), CMSError>
    where
        H: HashOneShot + HashAlgParams + AlgorithmOID,
        P: ContentVerifierProvider,
    {
        self.verify_with(e_content_type, content, provider, |algorithm, out| {
            digest_as::<H>(algorithm, content, out).map_err(digest_refused)
        })
    }

    /// Verifies this signer over content whose digest under `digest_algorithm` the caller
    /// computed, as it does for content read a piece at a time: the checks of
    /// [`verify`](Self::verify), with the digest compared and not recomputed. The digest
    /// algorithm is the caller's choice here too, and RFC 9708 Section 5's rule for an HSS key
    /// is not applied to it.
    ///
    /// # Errors
    /// [`CMSError::DigestAlgorithmMismatch`] if `digest_algorithm` is not the signer's,
    /// [`CMSError::NoSignedAttributes`] for a signer whose signature is over the content
    /// itself, and those of [`verify`](Self::verify).
    pub fn verify_digest<P: ContentVerifierProvider>(
        &self,
        e_content_type: &OID<'_>,
        digest_algorithm: &OID<'_>,
        digest: &[u8],
        provider: &P,
    ) -> Result<(), CMSError> {
        if self.digest_algorithm.algorithm != *digest_algorithm {
            return Err(CMSError::DigestAlgorithmMismatch);
        }
        if self.signed_attrs.is_none() {
            return Err(CMSError::NoSignedAttributes);
        }
        self.verify_with(e_content_type, &[], provider, |_, out| {
            let slot = out.get_mut(..digest.len()).ok_or(CMSError::MessageDigestMismatch)?;
            slot.copy_from_slice(digest);
            Ok(digest.len())
        })
    }

    /// A provider that accepts SHA-1 as a content digest does so for
    /// `sha-1WithRSAEncryption`, which a signer names as that or as `rsaEncryption`: a
    /// signature over a stronger hash does not take a SHA-1 digest of the content.
    ///
    /// # Errors
    /// [`CMSError::DigestAlgorithmMismatch`].
    pub(in crate::cms) fn check_sha1_digest(&self) -> Result<(), CMSError> {
        let signature = &self.signature_algorithm.algorithm;
        if self.digest_algorithm.algorithm == ID_SHA1
            && *signature != x509_oid::SHA1_WITH_RSA_ENCRYPTION
            && *signature != x509_oid::RSA_ENCRYPTION
        {
            return Err(CMSError::DigestAlgorithmMismatch);
        }
        Ok(())
    }

    /// RFC 6211 Section 3.1, for a signer that has the algorithm protection attribute:
    /// "The SignerInfo.digestAlgorithm field MUST be compared to the digestAlgorithm
    /// field in the attribute. If the fields are not the same (modulo encoding), then
    /// signature validation MUST fail", and the same of `signatureAlgorithm`. Section 2
    /// allows one instance of the attribute, with one value, in which "Exactly one of
    /// signatureAlgorithm or macAlgorithm SHALL be present": the signature's, for a
    /// signer.
    fn check_algorithm_protection(
        &self,
        attributes: &SignedAttributes<'_>,
    ) -> Result<(), CMSError> {
        let Some(protection) = algorithm_protection(attributes)? else { return Ok(()) };
        let same = match (&protection.signature_algorithm, &protection.mac_algorithm) {
            (Some(signature_algorithm), None) => {
                same_algorithm(&protection.digest_algorithm, &self.digest_algorithm)
                    && same_algorithm(signature_algorithm, &self.signature_algorithm)
            }
            _ => false,
        };
        if same { Ok(()) } else { Err(CMSError::AlgorithmProtectionMismatch) }
    }

    pub(in crate::cms) fn verify_with<P: ContentVerifierProvider>(
        &self,
        e_content_type: &OID<'_>,
        content: &[u8],
        provider: &P,
        content_digest: impl FnOnce(
            &AlgorithmIdentifier<'_>,
            &mut [u8; MAX_DIGEST_LEN],
        ) -> Result<usize, CMSError>,
    ) -> Result<(), CMSError> {
        if let Some(attributes) = &self.signed_attrs {
            self.check_algorithm_protection(attributes)?;
        }
        let combined = pkcs1::with_digest(&self.signature_algorithm, &self.digest_algorithm)?;
        let algorithm = combined.as_ref().unwrap_or(&self.signature_algorithm);
        let value = self.signature.as_bytes();
        let mut verifier = provider.verifier(algorithm, value).map_err(|e| match e {
            PKIXError::AlgorithmMismatch => CMSError::SignatureAlgorithmMismatch,
            e => e.into(),
        })?;

        let Some(attributes) = &self.signed_attrs else {
            // Section 5.3: signedAttrs "MUST be present if the content type of the
            // EncapsulatedContentInfo value being signed is not id-data".
            if *e_content_type != ID_DATA {
                return Err(CMSError::NoSignedAttributes);
            }
            // No attribute holds a digest to compare: the digest is computed only so that a
            // digestAlgorithm the provider does not accept is refused.
            if !DIGEST_WITHOUT_MEANING.contains(&self.signature_algorithm.algorithm) {
                let mut digest = [0u8; MAX_DIGEST_LEN];
                content_digest(&self.digest_algorithm, &mut digest)?;
            }
            // Section 5.4: with no signed attributes, the content itself is what is signed.
            verifier.do_update(content);
            verifier.do_verify_final()?;
            return Ok(());
        };

        // Section 5.6: the content-type attribute "MUST match the SignedData
        // encapContentInfo eContentType value".
        if attributes.content_type()? != *e_content_type {
            return Err(CMSError::ContentTypeMismatch);
        }
        // "The recipient MUST NOT rely on any message digest values computed by the
        // originator": the digest of the content is recomputed and compared.
        let mut digest = [0u8; MAX_DIGEST_LEN];
        let digest_len = content_digest(&self.digest_algorithm, &mut digest)?;
        if attributes.message_digest()?.as_bytes() != digest.get(..digest_len).unwrap_or(&[]) {
            return Err(CMSError::MessageDigestMismatch);
        }
        // Section 11.3: the attributes "MUST NOT include multiple instances of the
        // signing-time attribute", and "A signing-time attribute MUST have a single
        // attribute value", a `Time`.
        attributes.signing_time()?;
        // Section 5.4: the signature covers the DER encoding of the attributes under the
        // SET tag, which the verifier is streamed, so no buffer is needed.
        let over_der = attributes
            .write_der_for_signature(&mut |piece| verifier.do_update(piece))
            .and_then(|()| Ok(verifier.do_verify_final()?));
        if over_der.is_ok() || attributes.is_der_as_read() || !provider.accepts_signed_as_read() {
            return over_der;
        }
        // A signer that wrote another encoding and signed that.
        let mut verifier = provider.verifier(algorithm, value).map_err(|e| match e {
            PKIXError::AlgorithmMismatch => CMSError::SignatureAlgorithmMismatch,
            e => e.into(),
        })?;
        for piece in attributes.as_read_for_signature() {
            verifier.do_update(piece);
        }
        Ok(verifier.do_verify_final()?)
    }
}

/// The signature algorithms under which a signer without signed attributes may name any
/// digest. ML-DSA: "if no signed attributes are present, implementations MUST ignore the
/// content of the digestAlgorithm field" (RFC 9882 Section 3.3). SLH-DSA: "The
/// digestAlgorithm does not have any significance when signed attributes are absent", and
/// such a signer may "always use the SHA-256 algorithm identifier" (RFC 9814 Section 4).
const DIGEST_WITHOUT_MEANING: [OID<'static>; 15] = [
    x509_oid::ID_ML_DSA_44,
    x509_oid::ID_ML_DSA_65,
    x509_oid::ID_ML_DSA_87,
    x509_oid::ID_SLH_DSA_SHA2_128S,
    x509_oid::ID_SLH_DSA_SHA2_128F,
    x509_oid::ID_SLH_DSA_SHA2_192S,
    x509_oid::ID_SLH_DSA_SHA2_192F,
    x509_oid::ID_SLH_DSA_SHA2_256S,
    x509_oid::ID_SLH_DSA_SHA2_256F,
    x509_oid::ID_SLH_DSA_SHAKE_128S,
    x509_oid::ID_SLH_DSA_SHAKE_128F,
    x509_oid::ID_SLH_DSA_SHAKE_192S,
    x509_oid::ID_SLH_DSA_SHAKE_192F,
    x509_oid::ID_SLH_DSA_SHAKE_256S,
    x509_oid::ID_SLH_DSA_SHAKE_256F,
];

/// A provider's refusal of the signer's digest algorithm, as this module reports it.
pub(in crate::cms) fn digest_refused(e: PKIXError) -> CMSError {
    match e {
        PKIXError::AlgorithmMismatch => CMSError::DigestAlgorithmMismatch,
        e => e.into(),
    }
}

/// `CMSAlgorithmProtection` (RFC 6211 Section 2, in a module of IMPLICIT TAGS), as read.
#[derive(Asn1)]
pub(in crate::cms) struct CMSAlgorithmProtection<'a> {
    pub(in crate::cms) digest_algorithm: AlgorithmIdentifier<'a>,
    #[asn1(implicit = 1)]
    pub(in crate::cms) signature_algorithm: Option<AlgorithmIdentifier<'a>>,
    #[asn1(implicit = 2)]
    pub(in crate::cms) mac_algorithm: Option<AlgorithmIdentifier<'a>>,
}

/// The value of the one CMS algorithm protection attribute among `attributes`, if they
/// have it.
///
/// # Errors
/// [`CMSError::AlgorithmProtectionMismatch`] for a second instance, and the attribute's
/// own for a value that is not one `CMSAlgorithmProtection`.
pub(in crate::cms) fn algorithm_protection<'a>(
    attributes: &SignedAttributes<'a>,
) -> Result<Option<CMSAlgorithmProtection<'a>>, CMSError> {
    let mut found = None;
    for attribute in attributes.iter() {
        let attribute = attribute?;
        if attribute.attr_type == ID_AA_CMS_ALGORITHM_PROTECTION {
            if found.is_some() {
                return Err(CMSError::AlgorithmProtectionMismatch);
            }
            found = Some(attribute);
        }
    }
    let Some(attribute) = found else { return Ok(None) };
    Ok(Some(attribute.single_value()?.decode_as(&Config::BER)?))
}

/// Whether two identifiers are "the same (modulo encoding)" (RFC 6211 Section 3.1), by
/// Section 3's rules: the same algorithm with the same parameters, where absent and NULL
/// parameters are the same (the comparison that section leaves to the implementer), and
/// where two `RSASSA-PSS-params` are the same whether a field is "defaulted or is
/// explicitly provided".
pub(in crate::cms) fn same_algorithm(
    a: &AlgorithmIdentifier<'_>,
    b: &AlgorithmIdentifier<'_>,
) -> bool {
    if a.algorithm != b.algorithm {
        return false;
    }
    let none = |p: &Option<AlgorithmParameters<'_>>| {
        matches!(p, None | Some(AlgorithmParameters::Null(_)))
    };
    if none(&a.parameters) || none(&b.parameters) {
        return none(&a.parameters) && none(&b.parameters);
    }
    if a.parameters == b.parameters {
        return true;
    }
    #[cfg(feature = "rsa")]
    if a.algorithm == x509_oid::ID_RSASSA_PSS {
        return crate::operator::algorithms::same_pss_parameters(a, b);
    }
    false
}
