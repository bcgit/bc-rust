//! `rsaEncryption` as a signer's signature algorithm, RFC 3370 Section 3.2: "The
//! rsaEncryption algorithm identifier is used to identify RSA (PKCS #1 v1.5) signature
//! values regardless of the message digest algorithm employed", so the signature it names is
//! the `sha*WithRSAEncryption` of the signer's `digestAlgorithm`.

use crate::PKIXError;
use crate::asn1::{Null, OID};
use crate::operator::ContentSigner;
use crate::x509::{AlgorithmIdentifier, AlgorithmParameters, oid as x509_oid};

use crate::cms::error::CMSError;
use crate::operator::oid::{ID_SHA1, ID_SHA224, ID_SHA256, ID_SHA384, ID_SHA512};

/// Each of RFC 5754's digests with its `sha*WithRSAEncryption` (Section 3.2).
const WITH_DIGEST: [(OID<'static>, OID<'static>); 4] = [
    (ID_SHA224, x509_oid::SHA224_WITH_RSA_ENCRYPTION),
    (ID_SHA256, x509_oid::SHA256_WITH_RSA_ENCRYPTION),
    (ID_SHA384, x509_oid::SHA384_WITH_RSA_ENCRYPTION),
    (ID_SHA512, x509_oid::SHA512_WITH_RSA_ENCRYPTION),
];

/// For a `signature_algorithm` of `rsaEncryption`, the identifier that names the same
/// signature together with the digest; `None` for any other algorithm.
///
/// RFC 3370 Section 3.2: the "parameters field MUST be NULL". The digest is one of RFC
/// 5754's four, with absent or NULL parameters (Section 2), or SHA-1, with the same
/// (RFC 3370 Section 2.1).
pub(in crate::cms) fn with_digest(
    signature_algorithm: &AlgorithmIdentifier<'_>,
    digest_algorithm: &AlgorithmIdentifier<'_>,
) -> Result<Option<AlgorithmIdentifier<'static>>, CMSError> {
    if signature_algorithm.algorithm != x509_oid::RSA_ENCRYPTION {
        return Ok(None);
    }
    if !matches!(signature_algorithm.parameters, Some(AlgorithmParameters::Null(_))) {
        return Err(CMSError::SignatureAlgorithmMismatch);
    }
    if !matches!(digest_algorithm.parameters, None | Some(AlgorithmParameters::Null(_))) {
        return Err(CMSError::DigestAlgorithmMismatch);
    }
    // With SHA-1 the signature is `sha1WithRSAEncryption` (RFC 3370 Section 3.2). No signer
    // here is under it, and a provider verifies it only under a policy that allows it.
    let algorithm =
        match WITH_DIGEST.iter().find(|(digest, _)| *digest == digest_algorithm.algorithm) {
            Some((_, algorithm)) => algorithm,
            None if digest_algorithm.algorithm == ID_SHA1 => &x509_oid::SHA1_WITH_RSA_ENCRYPTION,
            None => return Err(CMSError::DigestAlgorithmMismatch),
        };
    Ok(Some(AlgorithmIdentifier {
        algorithm: algorithm.clone(),
        parameters: Some(AlgorithmParameters::Null(Null)),
    }))
}

/// An RSASSA-PKCS1-v1_5 [`ContentSigner`] that names its signature `rsaEncryption`, with
/// NULL parameters, in place of its `sha*WithRSAEncryption`: the identifier RFC 3370
/// Section 3.2 requires an implementation to support, and the one many producers write. The
/// signature is the inner signer's; a verifier reads the digest from `digestAlgorithm`.
///
/// For a signed-data signer only: a certificate's signature algorithm names its digest.
pub struct RSAEncryptionSigner<S>(S);

impl<S: ContentSigner> RSAEncryptionSigner<S> {
    /// `signer` under `rsaEncryption`.
    ///
    /// # Errors
    /// [`CMSError::SignatureAlgorithmMismatch`] if `signer`'s algorithm is not a
    /// `sha*WithRSAEncryption`, and [`CMSError::DigestAlgorithmMismatch`] if its digest is
    /// not that algorithm's (a [`WithDigest`](bouncycastle_pkix::operator::WithDigest) over another),
    /// which a verifier could not then recover.
    pub fn new(signer: S) -> Result<Self, CMSError> {
        let algorithm = signer.algorithm_identifier().algorithm;
        let (digest, _) = WITH_DIGEST
            .iter()
            .find(|(_, with_rsa)| *with_rsa == algorithm)
            .ok_or(CMSError::SignatureAlgorithmMismatch)?;
        if signer.digest_algorithm_identifier()?.algorithm != *digest {
            return Err(CMSError::DigestAlgorithmMismatch);
        }
        Ok(RSAEncryptionSigner(signer))
    }
}

impl<S: ContentSigner> ContentSigner for RSAEncryptionSigner<S> {
    fn digest_algorithm_identifier(&self) -> Result<AlgorithmIdentifier<'static>, PKIXError> {
        self.0.digest_algorithm_identifier()
    }

    fn content_digest_out(
        &self,
        content: &[u8],
        out: &mut [u8; crate::operator::MAX_DIGEST_LEN],
    ) -> Result<usize, PKIXError> {
        self.0.content_digest_out(content, out)
    }

    fn algorithm_identifier(&self) -> AlgorithmIdentifier<'static> {
        AlgorithmIdentifier {
            algorithm: x509_oid::RSA_ENCRYPTION,
            parameters: Some(AlgorithmParameters::Null(Null)),
        }
    }

    fn max_signature_value_len(&self) -> usize {
        self.0.max_signature_value_len()
    }

    fn do_update(&mut self, data: &[u8]) {
        self.0.do_update(data);
    }

    fn do_final_out(self, out: &mut [u8]) -> Result<usize, PKIXError> {
        self.0.do_final_out(out)
    }
}
