//! `id-alg-noSignature`, RFC 10002 Appendix C.1: what stands where the signature of a key that
//! cannot sign would be.

use crate::cmc::oid::ID_ALG_NO_SIGNATURE;
use crate::x509::{AlgorithmIdentifier, AlgorithmParameters};
#[cfg(feature = "digest")]
use crate::{
    PKIXError,
    asn1::{Error, ErrorKind, Null, OctetString, encode_to_slice},
    operator::{ContentSigner, MAX_DIGEST_LEN, digest_identifier, digest_out},
};
#[cfg(feature = "digest")]
use bouncycastle_core::traits::Hash;
#[cfg(feature = "digest")]
use bouncycastle_digest::{sha1::SHA1, sha2::SHA256};

/// Whether `algorithm` is `id-alg-noSignature`: "The parameters for id-alg-noSignature MUST be
/// present and MUST be encoded as NULL."
pub(crate) fn is_no_signature(algorithm: &AlgorithmIdentifier<'_>) -> bool {
    algorithm.algorithm == ID_ALG_NO_SIGNATURE
        && matches!(algorithm.parameters, Some(AlgorithmParameters::Null(_)))
}

/// The DER of a `NoSignatureValue`, an OCTET STRING of a SHA-1 hash.
#[cfg(feature = "digest")]
const VALUE_LEN: usize = 22;

/// Writes a `NoSignatureValue` in place of a signature. It is not public: with it a certificate
/// could be made that looks signed.
///
/// "NoSignatureValue contains the SHA-1 hash of the certification request": here the octets that
/// a signature would be over, since a request cannot hold its own hash. SHA-1 is the RFC's, and
/// carries nothing: the value "SHOULD be ignored", and is.
#[cfg(feature = "digest")]
#[derive(Default)]
pub(crate) struct NoSignatureSigner(SHA1);

#[cfg(feature = "digest")]
impl ContentSigner for NoSignatureSigner {
    fn algorithm_identifier(&self) -> AlgorithmIdentifier<'static> {
        AlgorithmIdentifier {
            algorithm: ID_ALG_NO_SIGNATURE,
            parameters: Some(AlgorithmParameters::Null(Null)),
        }
    }

    fn max_signature_value_len(&self) -> usize {
        VALUE_LEN
    }

    fn do_update(&mut self, data: &[u8]) {
        self.0.do_update(data);
    }

    fn do_final_out(self, out: &mut [u8]) -> Result<usize, PKIXError> {
        if out.len() < VALUE_LEN {
            let required = ErrorKind::InsufficientSize { required: VALUE_LEN };
            return Err(Error::new(required, 0).into());
        }
        let mut hash = [0; 20];
        self.0.do_final_out(&mut hash);
        Ok(encode_to_slice(&OctetString::new(&hash), out)?.len())
    }

    /// SHA-256, for the message digest attribute of a signed-data.
    fn digest_algorithm_identifier(&self) -> Result<AlgorithmIdentifier<'static>, PKIXError> {
        digest_identifier::<SHA256>()
    }

    fn content_digest_out(
        &self,
        content: &[u8],
        out: &mut [u8; MAX_DIGEST_LEN],
    ) -> Result<usize, PKIXError> {
        Ok(digest_out::<SHA256>(content, out))
    }
}
