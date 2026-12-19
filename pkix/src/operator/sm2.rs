//! SM2 signatures over SM3 as a certificate or a CMS structure carries them, with the
//! signer's identifier a parameter: [`SM2VerifierProvider`] over a public key and
//! [`SM2PrivateKeyHandle`] over a private key. An SM2 signature is over the signer's
//! identifier as well as the message, and nothing in a certificate says which identifier
//! its issuer signed under, so the two parties have to agree on it.
//!
//! [`DEFAULT_SIGNER_ID`] is what both use unless told otherwise, and what
//! [`KeySigner`], [`KeyVerifierProvider`](crate::operator::KeyVerifierProvider),
//! [`AnyPrivateKey`](crate::operator::AnyPrivateKey) and
//! [`AnyKeyVerifierProvider`](crate::operator::AnyKeyVerifierProvider) use for an SM2 key;
//! the last takes another from
//! [`VerifierPolicy::sm2_signer_id`](crate::operator::VerifierPolicy::sm2_signer_id), which
//! is how a certification path's validation is given one.
//!
//! Certificates, certification paths, CRLs, certification requests and CMS signed-data are
//! tested with it; the streaming CMS writers and readers, time-stamps, CMP and PKCS #12 are
//! not.
//!
//! ```
//! use bouncycastle_core::traits::KeyPairGenerator;
//! use bouncycastle_ec::sm2::{SM2PrivateKey, SM2SignerId};
//! use bouncycastle_pkix::operator::sm2::{SM2PrivateKeyHandle, SM2VerifierProvider};
//! use bouncycastle_pkix::operator::{ContentSigner, ContentVerifier, ContentVerifierProvider};
//! use bouncycastle_rng::DefaultRNG;
//!
//! let mut rng = DefaultRNG::default();
//! let (pk, sk) = SM2PrivateKey::generate(&mut rng).unwrap();
//! // RFC 8998 Section 3.2.1's identifier for a TLS 1.3 CertificateVerify.
//! let id = SM2SignerId(b"TLSv1.3+GM+Cipher+Suite");
//!
//! let handle = SM2PrivateKeyHandle::new(&sk).with_signer_id(id).unwrap();
//! let mut signer = handle.key_signer(&mut rng).unwrap();
//! let algorithm = signer.algorithm_identifier();
//! signer.do_update(b"to be signed");
//! let mut value = [0u8; 72];
//! let len = signer.do_final_out(&mut value).unwrap();
//!
//! let provider = SM2VerifierProvider::new(&pk).with_signer_id(id).unwrap();
//! let mut verifier = provider.verifier(&algorithm, &value[..len]).unwrap();
//! verifier.do_update(b"to be signed");
//! verifier.do_verify_final().unwrap();
//!
//! // Under the default identifier it is another signature.
//! let provider = SM2VerifierProvider::new(&pk);
//! let mut verifier = provider.verifier(&algorithm, &value[..len]).unwrap();
//! verifier.do_update(b"to be signed");
//! assert!(verifier.do_verify_final().is_err());
//! ```

use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::signature_key::OneShotSigningKey;
use bouncycastle_core::traits::RNG;
use bouncycastle_digest::sm3::SM3;
use bouncycastle_ec::sm2::{SIG_LEN, SM2, SM2PrivateKey, SM2PublicKey, SM2SignerId};

use crate::PKIXError;
use crate::operator::signer::value_out;
use crate::operator::{
    ContentVerifierProvider, KeyOnePassVerifier, KeySigner, KeyVerifier, MAX_DIGEST_LEN,
    OnePassVerifierProvider, PKIXSignatureAlgorithm, PrivateKeyHandle, StreamingPrivateKeyHandle,
    digest_as,
};
use crate::x509::{AlgorithmIdentifier, AlgorithmParameters, oid};

/// The identifier a certificate's SM2 signature is made and verified under when the issuer
/// has chosen no other: the ASCII string `1234567812345678`. RFC 8998 Section 3.2.1: "If
/// either a client or a server needs to verify the peer's SM2 certificate contained in the
/// Certificate message, then the following ASCII string value MUST be used as the SM2
/// identifier according to \[GMT.0009-2012\]: 1234567812345678", and "CAs may choose values
/// other than the ones mentioned above." Bouncy Castle Java signs under it when given no
/// other; OpenSSL 3.0 then signs and verifies under the empty identifier, so what its
/// commands made without a `distid` verifies under `SM2SignerId(b"")`.
pub const DEFAULT_SIGNER_ID: SM2SignerId<'static> = SM2SignerId(b"1234567812345678");

/// The longest identifier an SM2 signature can be under, in octets: its length in bits is
/// two octets of what is hashed with it (ISO/IEC 14888-3:2018 Section 6.12's `ENTL`).
pub const MAX_SIGNER_ID_LEN: usize = u16::MAX as usize / 8;

/// `id`, if an SM2 signature can be under it.
pub(in crate::operator) const fn checked_signer_id(id: &[u8]) -> Result<&[u8], PKIXError> {
    if id.len() > MAX_SIGNER_ID_LEN {
        return Err(PKIXError::Signature(SignatureError::LengthError(
            "an SM2 signer's identifier is longer than MAX_SIGNER_ID_LEN",
        )));
    }
    Ok(id)
}

/// The [`ContentSigner`](crate::operator::ContentSigner) over an SM2 private key.
pub type SM2KeySigner<'k> = KeySigner<'k, SM2, SM2PrivateKey, SIG_LEN>;

/// A [`ContentVerifierProvider`] over an SM2 public key and the signer's identifier,
/// [`DEFAULT_SIGNER_ID`] unless [`with_signer_id`](Self::with_signer_id) gives another. It
/// serves SM2 with SM3 with absent parameters and nothing else; the signature value is the
/// DER `SEQUENCE { r, s }`.
#[derive(Clone, Copy, Debug)]
pub struct SM2VerifierProvider<'k> {
    pk: &'k SM2PublicKey,
    id: SM2SignerId<'k>,
}

impl<'k> SM2VerifierProvider<'k> {
    /// A provider over `pk` under [`DEFAULT_SIGNER_ID`].
    pub const fn new(pk: &'k SM2PublicKey) -> Self {
        SM2VerifierProvider { pk, id: DEFAULT_SIGNER_ID }
    }

    /// This provider under `id`, which is to be the identifier the signer signed under.
    ///
    /// # Errors
    /// [`PKIXError::Signature`] with a [`SignatureError::LengthError`] if `id` is longer
    /// than [`MAX_SIGNER_ID_LEN`].
    pub const fn with_signer_id(mut self, id: SM2SignerId<'k>) -> Result<Self, PKIXError> {
        self.id = match checked_signer_id(id.0) {
            Ok(id) => SM2SignerId(id),
            Err(e) => return Err(e),
        };
        Ok(self)
    }
}

impl ContentVerifierProvider for SM2VerifierProvider<'_> {
    type Verifier<'p>
        = KeyVerifier<'p, SM2, SM2PublicKey, SIG_LEN>
    where
        Self: 'p;

    fn verifier<'p>(
        &'p self,
        algorithm: &AlgorithmIdentifier<'_>,
        value: &'p [u8],
    ) -> Result<Self::Verifier<'p>, PKIXError> {
        KeyVerifier::with_context(self.pk, algorithm, value, self.id)
    }

    /// SM3, the signature's own hash.
    fn content_digest_out(
        &self,
        digest_algorithm: &AlgorithmIdentifier<'_>,
        content: &[u8],
        out: &mut [u8; MAX_DIGEST_LEN],
    ) -> Result<usize, PKIXError> {
        digest_as::<SM3>(digest_algorithm, content, out)
    }
}

impl OnePassVerifierProvider for SM2VerifierProvider<'_> {
    type OnePassVerifier<'p>
        = KeyOnePassVerifier<'p, SM2, SM2PublicKey, SIG_LEN>
    where
        Self: 'p;

    fn one_pass_verifier<'p>(
        &'p self,
        algorithm: &AlgorithmIdentifier<'_>,
    ) -> Result<Self::OnePassVerifier<'p>, PKIXError> {
        KeyOnePassVerifier::with_context(self.pk, algorithm, self.id)
    }
}

/// An SM2 private key with the identifier it signs under, [`DEFAULT_SIGNER_ID`] unless
/// [`with_signer_id`](Self::with_signer_id) gives another: a [`PrivateKeyHandle`], so a
/// [`Credential`](crate::operator::Credential) can hold it, that signs SM2 with SM3 and
/// nothing else.
#[derive(Clone, Copy, Debug)]
pub struct SM2PrivateKeyHandle<'k> {
    key: &'k SM2PrivateKey,
    id: SM2SignerId<'k>,
}

impl<'k> SM2PrivateKeyHandle<'k> {
    /// A handle on `key` that signs under [`DEFAULT_SIGNER_ID`].
    pub const fn new(key: &'k SM2PrivateKey) -> Self {
        SM2PrivateKeyHandle { key, id: DEFAULT_SIGNER_ID }
    }

    /// This handle signing under `id`.
    ///
    /// # Errors
    /// [`PKIXError::Signature`] with a [`SignatureError::LengthError`] if `id` is longer
    /// than [`MAX_SIGNER_ID_LEN`].
    pub const fn with_signer_id(mut self, id: SM2SignerId<'k>) -> Result<Self, PKIXError> {
        self.id = match checked_signer_id(id.0) {
            Ok(id) => SM2SignerId(id),
            Err(e) => return Err(e),
        };
        Ok(self)
    }

    /// The key's signer of one signature, drawing the per-message secret from `rng`.
    ///
    /// # Errors
    /// [`PKIXError::Signature`] if the key refuses to make a signer.
    pub fn key_signer(&self, rng: &mut dyn RNG) -> Result<SM2KeySigner<'k>, PKIXError> {
        KeySigner::with_context(self.key, self.id, rng)
    }

    fn names(algorithm: &AlgorithmIdentifier<'_>) -> Result<(), PKIXError> {
        if *algorithm != <SM2 as PKIXSignatureAlgorithm<SIG_LEN>>::algorithm_identifier() {
            return Err(PKIXError::AlgorithmMismatch);
        }
        Ok(())
    }
}

impl PrivateKeyHandle for SM2PrivateKeyHandle<'_> {
    /// `id-ecPublicKey` with the SM2 curve.
    fn algorithm(&self) -> AlgorithmIdentifier<'static> {
        AlgorithmIdentifier {
            algorithm: oid::ID_EC_PUBLIC_KEY,
            parameters: Some(AlgorithmParameters::OID(oid::SM2P256V1)),
        }
    }

    fn max_signature_len(&self) -> usize {
        <SM2 as PKIXSignatureAlgorithm<SIG_LEN>>::MAX_SIGNATURE_VALUE_LEN
    }

    fn sign_out(
        &self,
        message: &[u8],
        algorithm: &AlgorithmIdentifier<'_>,
        rng: &mut dyn RNG,
        signature: &mut [u8],
    ) -> Result<usize, PKIXError> {
        Self::names(algorithm)?;
        value_out::<SM2, SIG_LEN>(signature, |value| {
            self.key.sign_out(message, self.id, rng, value)?;
            Ok(())
        })
    }
}

impl StreamingPrivateKeyHandle for SM2PrivateKeyHandle<'_> {
    type Signer<'k>
        = SM2KeySigner<'k>
    where
        Self: 'k;

    /// `scratch` is not used.
    fn signer<'k>(
        &'k self,
        algorithm: &AlgorithmIdentifier<'_>,
        rng: &'k mut dyn RNG,
        _scratch: &'k mut [u8],
    ) -> Result<Self::Signer<'k>, PKIXError> {
        Self::names(algorithm)?;
        self.key_signer(rng)
    }
}
