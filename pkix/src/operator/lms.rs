//! HSS signatures, of which LMS's are those of one level, as a certificate or a CMS structure
//! carries them (RFC 9802, RFC 9708): the verifier provider over a public key. The message is
//! hashed behind a randomizer that is in the signature, so the verifier is `core`'s
//! signature-first one, made from the signature value, and there is none for a value that
//! comes after what is signed.
//!
//! The key, `HSSPublicKey`, says what it is: `levels()`, `hash()`, and the parameter sets of its
//! top tree under `lms_public_key()`. Those of the trees below it are in the signature, and are
//! of SP 800-208 and over the key's hash function, or the signature is refused.
//!
//! # Memory Usage
//!
//! A verifier borrows the signature value and is 528 bytes on a 64-bit target.
//! `bouncycastle_pqc::lms` has the peak stack.
//!
//! # 🚨 Security Considerations 🚨
//!
//! There is no signer, and no form of a private key: an LMS private key is stateful, each of its
//! one-time keys signing once, and one restored from a copy or used in two places signs twice
//! with one of them, after which signatures can be forged. SP 800-208 leaves signing to
//! hardware that does not export the key.

use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::signature_key::SignatureFirstVerifyingKey;
use bouncycastle_core::traits::SignatureFirstVerifier;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_digest::sha3::SHAKE256;
use bouncycastle_pqc::lms::{HSSPublicKey, HSSVerifier, LMSHash};

use crate::PKIXError;
use crate::operator::{ContentVerifier, ContentVerifierProvider, MAX_DIGEST_LEN, digest_as};
use crate::x509::AlgorithmIdentifier;
use crate::x509::oid::ID_ALG_HSS_LMS_HASHSIG;

/// A [`ContentVerifierProvider`] over an HSS public key, serving `id-alg-hss-lms-hashsig` with
/// absent parameters and nothing else: "the encoding MUST omit the parameters field" (RFC 9802
/// Section 7).
///
/// A CMS signer must name the hash function of the key's tree as its digest algorithm, with
/// signed attributes or without (RFC 9708 Section 5): SHA-256 for a tree over SHA-256 or
/// SHA-256/192, and SHAKE256, with absent parameters and a 512-bit output, for one over
/// SHAKE256. [`SignerInfo::verify`](crate::cms::SignerInfo::verify) and
/// [`verify_digest`](crate::cms::SignerInfo::verify_digest), where the caller says which digest
/// it accepts, hold a signer to that one and not to this rule.
///
/// Verifying a certificate under a key of one level over SHA-256, and no other:
///
/// ```
/// use bouncycastle_pkix::PKIXError;
/// use bouncycastle_pkix::operator::lms::HSSKeyVerifierProvider;
/// use bouncycastle_pkix::x509::Certificate;
/// use bouncycastle_pqc::lms::{HSSPublicKey, LMSHash};
///
/// fn check(certificate: &Certificate<'_>, issuer: &Certificate<'_>) -> Result<(), PKIXError> {
///     let key: HSSPublicKey = issuer.public_key()?;
///     if key.levels() != 1 || key.hash() != LMSHash::SHA256 {
///         return Err(PKIXError::NotAcceptedByPolicy);
///     }
///     certificate.verify_signature(&HSSKeyVerifierProvider::new(&key))
/// }
/// ```
///
/// It has no verifier of a value that comes after what is signed:
///
/// ```compile_fail,E0277
/// use bouncycastle_pkix::operator::OnePassVerifierProvider;
/// use bouncycastle_pkix::operator::lms::HSSKeyVerifierProvider;
///
/// fn one_pass<P: OnePassVerifierProvider>(_: &P) {}
/// fn of(provider: &HSSKeyVerifierProvider<'_>) {
///     one_pass(provider);
/// }
/// ```
pub struct HSSKeyVerifierProvider<'k> {
    pk: &'k HSSPublicKey,
}

impl<'k> HSSKeyVerifierProvider<'k> {
    /// A provider over `pk`.
    pub fn new(pk: &'k HSSPublicKey) -> Self {
        HSSKeyVerifierProvider { pk }
    }
}

impl ContentVerifierProvider for HSSKeyVerifierProvider<'_> {
    type Verifier<'p>
        = HSSKeyVerifier<'p>
    where
        Self: 'p;

    fn verifier<'p>(
        &'p self,
        algorithm: &AlgorithmIdentifier<'_>,
        value: &'p [u8],
    ) -> Result<HSSKeyVerifier<'p>, PKIXError> {
        HSSKeyVerifier::new(self.pk, algorithm, value)
    }

    fn content_digest_out(
        &self,
        digest_algorithm: &AlgorithmIdentifier<'_>,
        content: &[u8],
        out: &mut [u8; MAX_DIGEST_LEN],
    ) -> Result<usize, PKIXError> {
        content_digest_out(self.pk, digest_algorithm, content, out)
    }
}

/// The digest of `content` under the hash function of `pk`'s tree, when that is what
/// `digest_algorithm` names: "digestAlgorithm MUST contain the one-way hash function used in
/// the HSS/LMS tree" (RFC 9708 Section 5). The RFC has identifiers for SHA-256 and SHAKE256,
/// which the 192-bit functions are truncations of.
pub(crate) fn content_digest_out(
    pk: &HSSPublicKey,
    digest_algorithm: &AlgorithmIdentifier<'_>,
    content: &[u8],
    out: &mut [u8; MAX_DIGEST_LEN],
) -> Result<usize, PKIXError> {
    match pk.hash() {
        LMSHash::SHA256 | LMSHash::SHA256_192 => {
            digest_as::<SHA256>(digest_algorithm, content, out)
        }
        LMSHash::SHAKE256_256 | LMSHash::SHAKE256_192 => {
            // RFC 8702 Section 3.1: "The OID encoding MUST omit the parameters field".
            if digest_algorithm.parameters.is_some() {
                return Err(PKIXError::AlgorithmMismatch);
            }
            digest_as::<SHAKE256>(digest_algorithm, content, out)
        }
    }
}

/// The [`ContentVerifier`] an [`HSSKeyVerifierProvider`] hands out.
pub struct HSSKeyVerifier<'k> {
    verifier: HSSVerifier<'k>,
}

impl<'k> HSSKeyVerifier<'k> {
    /// `pk`'s verifier of `value`, when `algorithm` is HSS's with no parameters.
    pub(crate) fn new(
        pk: &'k HSSPublicKey,
        algorithm: &AlgorithmIdentifier<'_>,
        value: &'k [u8],
    ) -> Result<Self, PKIXError> {
        if *algorithm != AlgorithmIdentifier::new(ID_ALG_HSS_LMS_HASHSIG) {
            return Err(PKIXError::AlgorithmMismatch);
        }
        let verifier = pk.create_verifier_for(value, ()).map_err(|e| match e {
            // The variant a value of the wrong length has under every other algorithm.
            SignatureError::LengthError(_) => {
                SignatureError::DecodingError("the signature value is not the algorithm's length")
            }
            e => e,
        })?;
        Ok(HSSKeyVerifier { verifier })
    }
}

impl ContentVerifier for HSSKeyVerifier<'_> {
    fn do_update(&mut self, data: &[u8]) {
        self.verifier.do_update(data);
    }

    fn do_verify_final(self) -> Result<(), PKIXError> {
        Ok(self.verifier.do_verify_final()?)
    }
}
