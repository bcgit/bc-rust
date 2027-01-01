//! Signing and verifying certificates: a [`ContentSigner`] or a [`ContentVerifierProvider`]
//! does the cryptography, this module the encoding around it.

use crate::asn1::{BitString, Int, NO_IMPLICIT_SETS};

use crate::PKIXError;
use crate::operator::{ContentSigner, sign_encoded, zeroized_on_error};
use crate::operator::{ContentVerifierProvider, verify_signed};
use crate::x509::certificate::{Certificate, SubjectPublicKeyInfo, TBSCertificate, Validity};
use crate::x509::extensions::Extensions;
use crate::x509::name::Name;
use bouncycastle_core::errors::RNGError;
use bouncycastle_core::traits::{RNG, RNGExt};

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
    /// [`PKIXError::AlgorithmMismatch`], [`PKIXError::UnusedBitsInSignature`],
    /// [`PKIXError::NoSignedBytes`] on a certificate built rather than decoded, and
    /// [`PKIXError::Signature`] when the value is not the algorithm's form or does not
    /// verify.
    pub fn verify_signature<P: ContentVerifierProvider>(
        &self,
        provider: &P,
    ) -> Result<(), PKIXError> {
        if self.signature_algorithm != self.tbs().signature {
            return Err(PKIXError::AlgorithmMismatch);
        }
        if self.signature_value.unused_bits() != 0 {
            return Err(PKIXError::UnusedBitsInSignature);
        }
        let signed = self.tbs_raw();
        if signed.is_empty() {
            return Err(PKIXError::NoSignedBytes);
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
/// [`PKIXError::AlgorithmMismatch`] if `tbs.signature` is not the signer's identifier,
/// [`PKIXError::InvalidForCreation`] for the refusals above, [`PKIXError::Signature`] from the
/// signer, and [`PKIXError::ASN1`] if `out` is too small
/// ([`ErrorKind::InsufficientSize`](bouncycastle_pkix::asn1::ErrorKind::InsufficientSize)) or a
/// value cannot be encoded.
pub fn sign_tbs_certificate_out<S: ContentSigner>(
    tbs: &TBSCertificate<'_>,
    signer: S,
    out: &mut [u8],
) -> Result<usize, PKIXError> {
    zeroized_on_error(out, |out| sign_into(tbs, signer, out))
}

fn sign_into<S: ContentSigner>(
    tbs: &TBSCertificate<'_>,
    signer: S,
    out: &mut [u8],
) -> Result<usize, PKIXError> {
    let identifier = signer.algorithm_identifier();
    if tbs.signature != identifier {
        return Err(PKIXError::AlgorithmMismatch);
    }
    if tbs.issuer.is_empty() {
        return Err(PKIXError::InvalidForCreation("the issuer name is empty"));
    }
    if !tbs.serial_number_is_conforming() {
        return Err(PKIXError::InvalidForCreation(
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
/// use bouncycastle_core::traits::KeyPairGenerator;
/// use bouncycastle_digest::sha2::SHA256;
/// use bouncycastle_ec::P256;
/// use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
/// use bouncycastle_rng::DefaultRNG;
/// use bouncycastle_pkix::operator::{KeySigner, KeyVerifierProvider};
/// use bouncycastle_pkix::x509::{
///     Certificate, CertificateBuilder, NameBuilder, SubjectPublicKeyInfo, Time, Validity, oid,
/// };
///
/// let mut rng = DefaultRNG::default();
/// let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng)?;
/// let mut spki_scratch = [0u8; 128];
/// let mut name_scratch = [0u8; 64];
/// let name = NameBuilder::new(&mut name_scratch).with_common_name("Example CA").finish()?;
///
/// let der = CertificateBuilder::self_signed(
///     1u64,
///     name,
///     Validity::new(Time::from_date(2026, 1, 1)?, Time::from_date(2036, 1, 1)?),
///     SubjectPublicKeyInfo::from_key(&pk, &mut spki_scratch)?,
/// )
/// .sign(KeySigner::new(&sk, &mut rng)?)?;
///
/// let certificate = Certificate::from_der(&der)?;
/// assert_eq!(certificate.signature_algorithm.algorithm, oid::ECDSA_WITH_SHA256);
/// certificate.verify_signature(&KeyVerifierProvider::new(&pk))?;
/// # Ok::<(), bouncycastle_pkix::PKIXError>(())
/// ```
#[derive(Clone, Debug)]
pub struct CertificateBuilder<'a> {
    serial_number: SerialNumber<'a>,
    issuer: Name<'a>,
    validity: Validity,
    subject: Name<'a>,
    subject_public_key_info: SubjectPublicKeyInfo<'a>,
    extensions: Option<Extensions<'a>>,
}

impl<'a> CertificateBuilder<'a> {
    /// A certificate of the fields every certificate has, less the signature algorithm.
    pub fn new(
        serial_number: impl Into<SerialNumber<'a>>,
        issuer: Name<'a>,
        validity: Validity,
        subject: Name<'a>,
        subject_public_key_info: SubjectPublicKeyInfo<'a>,
    ) -> Self {
        CertificateBuilder {
            serial_number: serial_number.into(),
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
        serial_number: impl Into<SerialNumber<'a>>,
        name: Name<'a>,
        validity: Validity,
        subject_public_key_info: SubjectPublicKeyInfo<'a>,
    ) -> Self {
        Self::new(serial_number, name.clone(), validity, name, subject_public_key_info)
    }

    /// A certificate whose issuer is the subject of `issuer`, the certificate of the key it
    /// is to be signed with: the name as that certificate has it, which is what RFC 5280
    /// Section 6.1.3 (a)(4) compares.
    pub fn issued_by(
        issuer: &Certificate<'a>,
        serial_number: impl Into<SerialNumber<'a>>,
        validity: Validity,
        subject: Name<'a>,
        subject_public_key_info: SubjectPublicKeyInfo<'a>,
    ) -> Self {
        let issuer = issuer.tbs().subject.clone();
        Self::new(serial_number, issuer, validity, subject, subject_public_key_info)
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
    /// As [`sign_tbs_certificate_out`], less [`PKIXError::AlgorithmMismatch`].
    pub fn sign_out<S: ContentSigner>(self, signer: S, out: &mut [u8]) -> Result<usize, PKIXError> {
        sign_tbs_certificate_out(&self.tbs(&signer)?, signer, out)
    }

    /// Signs with `signer` and returns the DER `Certificate`: [`sign_out`](Self::sign_out)
    /// into a buffer sized here.
    ///
    /// # Errors
    /// As [`sign_out`](Self::sign_out), less the buffer's.
    #[cfg(feature = "alloc")]
    pub fn sign<S: ContentSigner>(self, signer: S) -> Result<alloc::vec::Vec<u8>, PKIXError> {
        let tbs = self.tbs(&signer)?;
        let capacity = crate::operator::signed_capacity(tbs.encoded_len()?, &signer, 0)?;
        crate::operator::written(capacity, |out| sign_tbs_certificate_out(&tbs, signer, out))
    }

    /// The `TBSCertificate` of these fields under `signer`'s algorithm identifier.
    fn tbs<S: ContentSigner>(&self, signer: &S) -> Result<TBSCertificate<'_>, PKIXError> {
        let tbs = TBSCertificate::new(
            self.serial_number.as_int()?,
            signer.algorithm_identifier(),
            self.issuer.clone(),
            self.validity.clone(),
            self.subject.clone(),
            self.subject_public_key_info.clone(),
        );
        Ok(match &self.extensions {
            Some(extensions) => tbs.with_extensions(extensions.clone()),
            None => tbs,
        })
    }
}

/// A certificate's serial number as a [`CertificateBuilder`] takes it and a CRL is searched
/// for it: an [`Int`] over the caller's octets, or a `u64` or a
/// [random number](Self::from_rng), which is held here.
///
/// Signing refuses one that is not positive, zero among them, or is of more than 20 octets
/// (RFC 5280 Section 4.1.2.2).
#[derive(Clone, Debug)]
pub struct SerialNumber<'a>(Serial<'a>);

/// "Conforming CAs MUST NOT use serialNumber values longer than 20 octets" (Section 4.1.2.2).
const MAX_SERIAL_NUMBER_LEN: usize = 20;

/// `N` octets from `rng` that are, as they are, the content of a positive INTEGER of `N` octets.
/// The two bits that see to that are fixed, and the others random.
pub(crate) fn random_positive<const N: usize>(rng: &mut dyn RNG) -> Result<[u8; N], RNGError> {
    let mut octets = rng.next_array::<N>()?;
    if let Some(first) = octets.first_mut() {
        *first = 0x40 | (*first & 0x3F);
    }
    Ok(octets)
}

#[derive(Clone, Debug)]
enum Serial<'a> {
    Borrowed(Int<'a>),
    /// The value big-endian, after as many octets of zero as there is room for. It is not
    /// negative: the first octet is under 0x80.
    Held([u8; MAX_SERIAL_NUMBER_LEN]),
}

impl<'a> From<Int<'a>> for SerialNumber<'a> {
    fn from(serial_number: Int<'a>) -> Self {
        SerialNumber(Serial::Borrowed(serial_number))
    }
}

impl<'a> From<&Int<'a>> for SerialNumber<'a> {
    fn from(serial_number: &Int<'a>) -> Self {
        SerialNumber(Serial::Borrowed(serial_number.clone()))
    }
}

impl From<u64> for SerialNumber<'_> {
    fn from(serial_number: u64) -> Self {
        let mut held = [0u8; MAX_SERIAL_NUMBER_LEN];
        if let Some(value) = held.last_chunk_mut::<8>() {
            *value = serial_number.to_be_bytes();
        }
        SerialNumber(Serial::Held(held))
    }
}

impl SerialNumber<'static> {
    /// A positive number of 20 octets, 158 bits of them from `rng`.
    ///
    /// A number "MUST be unique for each certificate issued by a given CA" (RFC 5280 Section
    /// 4.1.2.2), which as many random bits as these make it. A CA that records its numbers has
    /// this one from [`as_int`](Self::as_int).
    ///
    /// # Errors
    /// [`PKIXError::RNG`] if `rng` fails.
    pub fn from_rng(rng: &mut dyn RNG) -> Result<Self, PKIXError> {
        Ok(SerialNumber(Serial::Held(random_positive(rng)?)))
    }
}

impl SerialNumber<'_> {
    /// The number as an INTEGER's content, in the fewest octets.
    ///
    /// # Errors
    /// None for a number of any of the forms a [`SerialNumber`] is made from.
    pub fn as_int(&self) -> Result<Int<'_>, PKIXError> {
        match &self.0 {
            Serial::Borrowed(serial_number) => Ok(serial_number.clone()),
            Serial::Held(held) => {
                // A leading zero octet stays only where the next has its top bit set.
                let mut minimal = held.as_slice();
                while let [0x00, next, ..] = minimal
                    && next & 0x80 == 0
                {
                    minimal = minimal.get(1..).unwrap_or(minimal);
                }
                Ok(Int::new(minimal)?)
            }
        }
    }
}
