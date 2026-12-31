//! A signer that owns its key: for a key read where it is used, with nothing to borrow it
//! from.

use alloc::boxed::Box;

use bouncycastle_core::key_material::SecretVec;
use bouncycastle_core::traits::RNG;

use crate::PKIXError;
use crate::operator::credential::sign_whole;
use crate::operator::named_signature::NamedSignature;
use crate::operator::{AnyPrivateKey, ContentSigner, MAX_DIGEST_LEN, PrivateKeyHandle};
use crate::pkcs::PrivateKeyInfo;
use crate::x509::AlgorithmIdentifier;

/// A [`ContentSigner`] that owns its key, an [`AnyPrivateKey`] in a `Box`, and the buffer
/// it gathers what is signed in, so that it borrows the RNG alone: as
/// [`HandleSigner`](crate::operator::HandleSigner) the key signs at the end, the whole
/// of what it was given, and the CMS digest is the one that signer pairs with the
/// algorithm. The key and the buffer are wiped when the signer is dropped, which its
/// final call does.
///
/// ```
/// # #[cfg(all(feature = "ecdsa", feature = "std"))] {
/// use bouncycastle_core::traits::KeyPairGenerator;
/// use bouncycastle_digest::sha2::SHA256;
/// use bouncycastle_ec::P256;
/// use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
/// use bouncycastle_pkix::asn1::Int;
/// use bouncycastle_pkix::operator::{AnyKeyVerifierProvider, OwnedKeySigner};
/// use bouncycastle_pkix::pkcs::algorithms::ExportablePrivateKey;
/// use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
/// use bouncycastle_pkix::x509::{Certificate, CertificateBuilder, NameBuilder, Time, Validity};
/// use bouncycastle_rng::DefaultRNG;
///
/// let mut rng = DefaultRNG::default();
/// let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
/// let (mut info, mut name, mut spki) = ([0u8; 256], Vec::new(), Vec::new());
/// let info = sk.to_private_key_info(&mut info).unwrap();
///
/// // The key's own choice of algorithm: ECDSA with SHA-256 for a P-256 key.
/// let signer = OwnedKeySigner::from_private_key_info(&info, &mut rng).unwrap();
/// let name = NameBuilder::new_vec_backed(&mut name).with_common_name("signer").finish();
/// let year = |year| Time::new(year, 1, 1, 0, 0, 0).unwrap();
/// let validity = Validity::new(year(2026), year(2036));
/// let spki = pk.to_spki_vec_backed(&mut spki).unwrap();
/// let serial = Int::new(&[1]).unwrap();
/// let der = CertificateBuilder::self_signed(serial, name.unwrap(), validity, spki.clone())
///     .sign(signer)
///     .unwrap();
/// let provider = AnyKeyVerifierProvider::from_spki(&spki).unwrap();
/// Certificate::from_der(&der).unwrap().verify_signature(&provider).unwrap();
/// # }
/// ```
pub struct OwnedKeySigner<'r> {
    key: Box<AnyPrivateKey>,
    named: NamedSignature,
    rng: &'r mut dyn RNG,
    /// What has been given to sign, at its front.
    message: SecretVec,
    len: usize,
}

impl<'r> OwnedKeySigner<'r> {
    /// A signer over `key` under `algorithm`, a signature algorithm identifier as the
    /// signer will write it, drawing from `rng` what the algorithm needs. The key is not
    /// asked whether it signs under `algorithm` until the final call.
    ///
    /// # Errors
    /// [`PKIXError::AlgorithmMismatch`] if `algorithm` is not one
    /// [`HandleSigner::new`](crate::operator::HandleSigner::new) takes.
    pub fn new(
        key: Box<AnyPrivateKey>,
        algorithm: &AlgorithmIdentifier<'_>,
        rng: &'r mut dyn RNG,
    ) -> Result<Self, PKIXError> {
        let named = NamedSignature::of(algorithm).ok_or(PKIXError::AlgorithmMismatch)?;
        Ok(OwnedKeySigner { key, named, rng, message: SecretVec::new(0), len: 0 })
    }

    /// A signer over the key in `info`, read as
    /// [`AnyPrivateKey::from_private_key_info_boxed`] reads it, under the key's own choice
    /// of signature algorithm ([`PrivateKeyHandle::signature_algorithm`]).
    ///
    /// # Errors
    /// Those of [`AnyPrivateKey::from_private_key_info`], which gives
    /// [`PKIXError::UnsupportedKeyAlgorithm`] for a key of a kind it does not read, of
    /// [`PrivateKeyHandle::signature_algorithm`] and of [`new`](Self::new).
    pub fn from_private_key_info(
        info: &PrivateKeyInfo<'_>,
        rng: &'r mut dyn RNG,
    ) -> Result<Self, PKIXError> {
        let key = AnyPrivateKey::from_private_key_info_boxed(info)?;
        let algorithm = PrivateKeyHandle::signature_algorithm(&*key)?;
        Self::new(key, &algorithm, rng)
    }
}

impl ContentSigner for OwnedKeySigner<'_> {
    fn algorithm_identifier(&self) -> AlgorithmIdentifier<'static> {
        self.named.algorithm_identifier()
    }

    fn max_signature_value_len(&self) -> usize {
        PrivateKeyHandle::max_signature_len(&*self.key)
    }

    fn do_update(&mut self, data: &[u8]) {
        let end = self.len.saturating_add(data.len());
        if end > self.message.len() {
            // A buffer at least twice as long, so that the copies made as a message grows
            // are bounded by its length; the one it replaces is wiped as it is dropped.
            let mut longer = SecretVec::new(end.max(self.message.len().saturating_mul(2)));
            if let (Some(to), Some(gathered)) =
                (longer.get_mut(..self.len), self.message.get(..self.len))
            {
                to.copy_from_slice(gathered);
            }
            self.message = longer;
        }
        if let Some(to) = self.message.get_mut(self.len..end) {
            to.copy_from_slice(data);
        }
        self.len = end;
    }

    /// [`SignatureError::LengthError`](bouncycastle_core::errors::SignatureError::LengthError)
    /// in a [`PKIXError::Signature`] if the key reports a signature longer than `out` or
    /// than its longest, and otherwise as [`PrivateKeyHandle::sign_out`]:
    /// [`PKIXError::AlgorithmMismatch`] if the key does not sign under the signer's
    /// algorithm. `out` is zero after any of them, and past the signature otherwise.
    fn do_final_out(self, out: &mut [u8]) -> Result<usize, PKIXError> {
        out.fill(0);
        let message = self.message.get(..self.len).unwrap_or_default();
        sign_whole(&*self.key, &self.named, self.rng, message, out)
    }

    fn digest_algorithm_identifier(&self) -> Result<AlgorithmIdentifier<'static>, PKIXError> {
        self.named.digest_algorithm_identifier()
    }

    fn content_digest_out(
        &self,
        content: &[u8],
        out: &mut [u8; MAX_DIGEST_LEN],
    ) -> Result<usize, PKIXError> {
        Ok(self.named.content_digest_out(content, out))
    }
}
