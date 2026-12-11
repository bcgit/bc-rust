//! Signing and verifying certificates: a [`ContentSigner`] or a [`ContentVerifierProvider`]
//! does the cryptography, this module the encoding around it.

use crate::asn1::{BitString, Int, NO_IMPLICIT_SETS};

use crate::PkixError;
use crate::operator::{ContentSigner, sign_encoded, zeroized_on_error};
use crate::operator::{ContentVerifierProvider, verify_signed};
use crate::x509::certificate::{Certificate, SubjectPublicKeyInfo, TBSCertificate, Validity};
use crate::x509::extensions::Extensions;
use crate::x509::name::Name;

impl<'a> Certificate<'a> {
    /// Checks the signature with a verifier from `provider`, which holds the key the caller
    /// trusts: the certificate's `signatureAlgorithm` and `tbsCertificate.signature` must be
    /// the same identifier (RFC 5280 Section 4.1.1.2) and one the provider serves, the
    /// signature value must be whole octets, and the verifier must accept it over the
    /// TBSCertificate (Section 4.1.1.3): over its DER form when it was read in another
    /// encoding, as [`write_der_form`](crate::asn1::write_der_form) has that, and failing
    /// that, for a provider that
    /// [accepts it](ContentVerifierProvider::accepts_signed_as_read), over the bytes as
    /// decoded. Nothing else about the certificate is checked.
    ///
    /// # Errors
    /// [`PkixError::AlgorithmMismatch`], [`PkixError::UnusedBitsInSignature`],
    /// [`PkixError::NoSignedBytes`] on a certificate built rather than decoded, and
    /// [`PkixError::Signature`] when the value is not the algorithm's form or does not
    /// verify.
    pub fn verify_signature<P: ContentVerifierProvider>(
        &self,
        provider: &P,
    ) -> Result<(), PkixError> {
        if self.signature_algorithm != self.tbs().signature {
            return Err(PkixError::AlgorithmMismatch);
        }
        if self.signature_value.unused_bits() != 0 {
            return Err(PkixError::UnusedBitsInSignature);
        }
        let signed = self.tbs_raw();
        if signed.is_empty() {
            return Err(PkixError::NoSignedBytes);
        }
        let value = self.signature_value.data();
        verify_signed(provider, &self.signature_algorithm, signed, NO_IMPLICIT_SETS, value)
    }
}

/// Signs `tbs` with `signer` and writes the DER `Certificate` into the front of `out`,
/// zeroized first and left so on every error, returning its length. `tbs.signature` must
/// already be the signer's identifier, since it is part of what is signed; `out` must hold
/// the certificate plus [`max_signature_value_len`](ContentSigner::max_signature_value_len)
/// octets of working space, where the signature value is staged.
///
/// What a conforming CA may not issue is refused before signing: an empty issuer (RFC 5280
/// Section 4.1.2.4) and a serial number that is not positive or is longer than 20 octets
/// (Section 4.1.2.2). The profile's structural rules are the types' own.
///
/// # Errors
/// [`PkixError::AlgorithmMismatch`] if `tbs.signature` is not the signer's identifier,
/// [`PkixError::InvalidForCreation`] for the refusals above, [`PkixError::Signature`] from the
/// signer, and [`PkixError::Asn1`] if `out` is too small
/// ([`ErrorKind::InsufficientSize`](bouncycastle_pkix::asn1::ErrorKind::InsufficientSize)) or a
/// value cannot be encoded.
pub fn sign_tbs_certificate_out<S: ContentSigner>(
    tbs: &TBSCertificate<'_>,
    signer: S,
    out: &mut [u8],
) -> Result<usize, PkixError> {
    zeroized_on_error(out, |out| sign_into(tbs, signer, out))
}

fn sign_into<S: ContentSigner>(
    tbs: &TBSCertificate<'_>,
    signer: S,
    out: &mut [u8],
) -> Result<usize, PkixError> {
    let identifier = signer.algorithm_identifier();
    if tbs.signature != identifier {
        return Err(PkixError::AlgorithmMismatch);
    }
    if tbs.issuer.is_empty() {
        return Err(PkixError::InvalidForCreation("the issuer name is empty"));
    }
    if !tbs.serial_number_is_conforming() {
        return Err(PkixError::InvalidForCreation(
            "the serial number is not a positive integer of at most 20 octets",
        ));
    }
    // The signed bytes are the TBSCertificate's DER, encoded at the front for the signer and
    // encoded again by the certificate below (DER is canonical, so identically).
    let (front, value) = sign_encoded(tbs, signer, out)?;
    let certificate = Certificate::new(tbs.clone(), identifier, BitString::new(0, value)?);
    certificate.encode_out(front)
}

/// A certificate to be signed: what the issuer decides, with the signature algorithm left
/// to the signer. [`sign_out`](Self::sign_out) takes the `signature` field from the signer's
/// identifier, so the two cannot disagree, and the version from the fields present (RFC 5280
/// Section 4.1.2.1): `v3` with extensions, `v1` without. A certificate with a unique
/// identifier is built as a [`TBSCertificate`] and signed with [`sign_tbs_certificate_out`].
///
/// ```
/// use bouncycastle_pkix::asn1::Int;
/// use bouncycastle_core::traits::KeyPairGenerator;
/// use bouncycastle_digest::sha2::SHA256;
/// use bouncycastle_ec::P256;
/// use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
/// use bouncycastle_rng::DefaultRNG;
/// use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
/// use bouncycastle_pkix::operator::{KeySigner, KeyVerifierProvider};
/// use bouncycastle_pkix::x509::{Certificate, CertificateBuilder, NameBuilder, Time, Validity, oid};
///
/// let mut rng = DefaultRNG::default();
/// let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng)?;
/// let mut spki_scratch = [0u8; 128];
/// let mut name_scratch = [0u8; 64];
/// let name = NameBuilder::new(&mut name_scratch).with_common_name("Example CA").finish()?;
///
/// let der = CertificateBuilder::self_signed(
///     Int::new(&[0x01])?,
///     name,
///     Validity::new(Time::new(2026, 1, 1, 0, 0, 0)?, Time::new(2036, 1, 1, 0, 0, 0)?),
///     pk.to_spki(&mut spki_scratch)?,
/// )
/// .sign(KeySigner::new(&sk, &mut rng)?)?;
///
/// let certificate = Certificate::from_der(&der)?;
/// assert_eq!(certificate.signature_algorithm.algorithm, oid::ECDSA_WITH_SHA256);
/// certificate.verify_signature(&KeyVerifierProvider::new(&pk))?;
/// # Ok::<(), bouncycastle_pkix::PkixError>(())
/// ```
#[derive(Clone, Debug)]
pub struct CertificateBuilder<'a> {
    serial_number: Int<'a>,
    issuer: Name<'a>,
    validity: Validity,
    subject: Name<'a>,
    subject_public_key_info: SubjectPublicKeyInfo<'a>,
    extensions: Option<Extensions<'a>>,
}

impl<'a> CertificateBuilder<'a> {
    /// A certificate of the fields every certificate has, less the signature algorithm.
    pub fn new(
        serial_number: Int<'a>,
        issuer: Name<'a>,
        validity: Validity,
        subject: Name<'a>,
        subject_public_key_info: SubjectPublicKeyInfo<'a>,
    ) -> Self {
        CertificateBuilder {
            serial_number,
            issuer,
            validity,
            subject,
            subject_public_key_info,
            extensions: None,
        }
    }

    /// A certificate whose issuer is its subject, `name`: a root's, to be signed with the key
    /// that `subject_public_key_info` carries.
    pub fn self_signed(
        serial_number: Int<'a>,
        name: Name<'a>,
        validity: Validity,
        subject_public_key_info: SubjectPublicKeyInfo<'a>,
    ) -> Self {
        Self::new(serial_number, name.clone(), validity, name, subject_public_key_info)
    }

    /// Sets the extensions.
    pub fn with_extensions(mut self, extensions: Extensions<'a>) -> Self {
        self.extensions = Some(extensions);
        self
    }

    /// Signs with `signer`, under its algorithm identifier, and writes the DER `Certificate`
    /// into the front of `out`, returning its length: [`sign_tbs_certificate_out`] over the
    /// `TBSCertificate` these fields and the signer make, with its buffer contract and its
    /// refusals.
    ///
    /// # Errors
    /// As [`sign_tbs_certificate_out`], less [`PkixError::AlgorithmMismatch`].
    pub fn sign_out<S: ContentSigner>(self, signer: S, out: &mut [u8]) -> Result<usize, PkixError> {
        sign_tbs_certificate_out(&self.tbs(&signer), signer, out)
    }

    /// Signs with `signer` and returns the DER `Certificate`: [`sign_out`](Self::sign_out)
    /// into a buffer sized here.
    ///
    /// # Errors
    /// As [`sign_out`](Self::sign_out), less the buffer's.
    #[cfg(feature = "alloc")]
    pub fn sign<S: ContentSigner>(self, signer: S) -> Result<alloc::vec::Vec<u8>, PkixError> {
        let tbs = self.tbs(&signer);
        let capacity = crate::operator::signed_capacity(tbs.encoded_len()?, &signer, 0)?;
        crate::operator::written(capacity, |out| sign_tbs_certificate_out(&tbs, signer, out))
    }

    /// The `TBSCertificate` of these fields under `signer`'s algorithm identifier.
    fn tbs<S: ContentSigner>(self, signer: &S) -> TBSCertificate<'a> {
        let tbs = TBSCertificate::new(
            self.serial_number,
            signer.algorithm_identifier(),
            self.issuer,
            self.validity,
            self.subject,
            self.subject_public_key_info,
        );
        match self.extensions {
            Some(extensions) => tbs.with_extensions(extensions),
            None => tbs,
        }
    }
}
