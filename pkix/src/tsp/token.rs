//! The time-stamp token and its verification, RFC 3161 Sections 2.3 and 2.4.2 as updated by
//! RFC 5816.

use crate::PkixError;
use crate::asn1::{Any, Config, Decode, Oid, Tolerance, Tolerances};
use crate::cms::{Attribute, CmsError, ContentInfo, SignedAttributes, SignedData, SignerInfo};
use crate::operator::oid::ID_SHA1;
use crate::operator::{ContentVerifierProvider, MAX_DIGEST_LEN, digest_as};
use crate::x509::oid::{ID_CE_EXT_KEY_USAGE, ID_KP_TIME_STAMPING};
use crate::x509::{AlgorithmIdentifier, Certificate, ExtendedKeyUsage};
use bouncycastle_core::traits::{AlgorithmOID, HashAlgParams, HashOneShot};

use crate::tsp::error::TspError;
use crate::tsp::ess::{IssuerSerial, SigningCertificate, SigningCertificateV2};
use crate::tsp::messages::{TSTInfo, decode_whole};
use crate::tsp::oid::{ID_AA_SIGNING_CERTIFICATE, ID_AA_SIGNING_CERTIFICATE_V2, ID_CT_TST_INFO};

/// The signing-certificate attributes are read with an encoded DEFAULT tolerated: some
/// implementations write `ESSCertIDv2`'s SHA-256 `hashAlgorithm` out.
const ESS_CONFIG: Config =
    Config::DER.with_tolerances(Tolerances::NONE.with(Tolerance::EncodedDefault));

/// `TimeStampToken ::= ContentInfo` (RFC 3161 Section 2.4.2): a signed-data whose content is
/// a [`TSTInfo`] and whose one signer is the TSA.
#[derive(Clone, Debug)]
pub struct TimeStampToken<'a> {
    signed_data: SignedData<'a>,
    signer: SignerInfo<'a>,
    tst_info: TSTInfo<'a>,
}

impl<'a> TimeStampToken<'a> {
    /// Decodes a time-stamp token, the whole of `ber`, as [`ContentInfo::from_ber`] and
    /// then [`from_content_info`](Self::from_content_info) read it: a token is a CMS
    /// message, which is BER, and `scratch` is used as the first uses its own.
    ///
    /// # Errors
    /// [`TspError::Asn1`] for anything the BER rules refuse and trailing bytes, and those
    /// of [`from_content_info`](Self::from_content_info).
    pub fn from_ber(ber: &'a [u8], scratch: &'a mut [u8]) -> Result<Self, TspError> {
        Self::from_content_info(&ContentInfo::from_ber(ber, scratch)?)
    }

    /// Reads `info` as a time-stamp token: a signed-data with encapsulated content of type
    /// `id-ct-TSTInfo`, which is the DER of a version 1 [`TSTInfo`], and exactly one signer.
    ///
    /// # Errors
    /// [`TspError::Cms`] with [`CmsError::NotSignedData`] or
    /// [`CmsError::NoEncapsulatedContent`], [`TspError::NotTimeStampToken`],
    /// [`TspError::UnsupportedVersion`], [`TspError::SignerCount`], and [`TspError::Asn1`]
    /// if a part does not decode.
    pub fn from_content_info(info: &ContentInfo<'a>) -> Result<Self, TspError> {
        let signed_data = info.signed_data()?;
        if signed_data.encap_content_info.e_content_type != ID_CT_TST_INFO {
            return Err(TspError::NotTimeStampToken);
        }
        // "The eContent SHALL be the DER-encoded value of TSTInfo."
        let content = signed_data.content().ok_or(CmsError::NoEncapsulatedContent)?;
        let tst_info: TSTInfo<'a> = decode_whole(content)?;
        if tst_info.version != 1 {
            return Err(TspError::UnsupportedVersion);
        }
        // "The time-stamp token MUST NOT contain any signatures other than the signature of
        // the TSA."
        let mut signers = signed_data.signers();
        let signer = match (signers.next(), signers.next()) {
            (Some(signer), None) => signer?,
            _ => return Err(TspError::SignerCount),
        };
        Ok(TimeStampToken { signed_data, signer, tst_info })
    }

    /// What the token signs: the imprint, the time, the serial number and the rest.
    pub fn tst_info(&self) -> &TSTInfo<'a> {
        &self.tst_info
    }

    /// The signed-data, for its certificates and CRLs.
    pub fn signed_data(&self) -> &SignedData<'a> {
        &self.signed_data
    }

    /// The TSA's `SignerInfo`.
    pub fn signer_info(&self) -> &SignerInfo<'a> {
        &self.signer
    }

    /// The value of the signer's signing-certificate attribute (RFC 2634 Section 5.4), if it
    /// has one.
    ///
    /// # Errors
    /// [`TspError::RepeatedSigningCertificate`] for two such attributes, [`TspError::Cms`]
    /// with [`CmsError::AttributeValueCount`] for other than one value, and
    /// [`TspError::Asn1`] if the value does not decode.
    pub fn signing_certificate(&self) -> Result<Option<SigningCertificate<'a>>, TspError> {
        self.signed_attribute(&ID_AA_SIGNING_CERTIFICATE)
    }

    /// The value of the signer's signing-certificate-v2 attribute (RFC 5035 Section 3), if
    /// it has one.
    ///
    /// # Errors
    /// Those of [`signing_certificate`](Self::signing_certificate).
    pub fn signing_certificate_v2(&self) -> Result<Option<SigningCertificateV2<'a>>, TspError> {
        self.signed_attribute(&ID_AA_SIGNING_CERTIFICATE_V2)
    }

    /// The one value of the one signed attribute of type `id`, if there is such an
    /// attribute.
    fn signed_attribute<T: Decode<'a>>(&self, id: &Oid<'_>) -> Result<Option<T>, TspError> {
        let Some(attributes) = &self.signer.signed_attrs else { return Ok(None) };
        let Some(value) = single_attribute_value(attributes, id)? else { return Ok(None) };
        Ok(Some(value.decode_as::<T>(&ESS_CONFIG)?))
    }

    /// Verifies the token against the TSA's certificate, `tsa_certificate` in DER, with a
    /// verifier from `provider`, which holds that certificate's key:
    ///
    /// - the certificate's extended key usage is critical and is `id-kp-timeStamping` alone
    ///   (RFC 3161 Section 2.3; [`check_tsa_certificate`]);
    /// - the signer verifies over the `TSTInfo` as [`SignedData::verify_signer`] has it;
    /// - the signer has a signing-certificate attribute, a signing-certificate-v2 attribute
    ///   or both (RFC 3161 Section 2.4.2, RFC 5816 Section 2.2.1), and the first certificate
    ///   identifier of each is the hash of `tsa_certificate`, with its issuer and serial
    ///   number where the identifier gives them (RFC 2634 Section 5.4: "If the hash of the
    ///   certificate does not match the certificate used to verify the signature, the
    ///   signature MUST be considered invalid").
    ///
    /// The hash is SHA-1 for the first attribute, and for the second whichever of SHA-256,
    /// SHA-384, SHA-512 and SHA-1 its `hashAlgorithm` names.
    ///
    /// Not checked: that the certificate is one the caller should trust, is within its
    /// validity or is unrevoked, the `tsa` name hint, and the time itself. A certificate
    /// taken from the token is given here as [`Certificate::encode_out`] writes it.
    ///
    /// # Errors
    /// [`TspError::X509`] or [`TspError::Asn1`] if the certificate does not decode,
    /// [`TspError::ExtendedKeyUsage`], [`TspError::MissingSigningCertificate`],
    /// [`TspError::SigningCertificateMismatch`], [`TspError::CertificateHashAlgorithm`],
    /// those of [`signing_certificate`](Self::signing_certificate), and those of
    /// [`SignedData::verify_signer`], its [`CmsError::Signature`] as
    /// [`TspError::Signature`].
    #[cfg(any(feature = "ecdsa", feature = "mldsa", feature = "rsa"))]
    pub fn verify<P>(&self, tsa_certificate: &[u8], provider: &P) -> Result<(), TspError>
    where
        P: ContentVerifierProvider,
    {
        use bouncycastle_digest::sha1::SHA1;
        use bouncycastle_digest::sha2::{SHA256, SHA384, SHA512};

        self.verify_with(tsa_certificate, provider, |algorithm, certificate, out| {
            digest_as::<SHA256>(algorithm, certificate, out)
                .or_else(|_| digest_as::<SHA384>(algorithm, certificate, out))
                .or_else(|_| digest_as::<SHA512>(algorithm, certificate, out))
                .or_else(|_| digest_as::<SHA1>(algorithm, certificate, out))
        })
    }

    /// As [`verify`](Self::verify), with the key `tsa_certificate` holds, of whichever type
    /// it is: for a caller that has decided to trust the certificate.
    ///
    /// # Errors
    /// Those of [`verify`](Self::verify), and of
    /// [`AnyKeyVerifierProvider::from_certificate`](crate::operator::AnyKeyVerifierProvider::from_certificate)
    /// as [`TspError::X509`].
    #[cfg(any(feature = "ecdsa", feature = "mldsa", feature = "rsa"))]
    pub fn verify_by_certificate(&self, tsa_certificate: &[u8]) -> Result<(), TspError> {
        let certificate = Certificate::from_der(tsa_certificate)?;
        let provider = crate::operator::AnyKeyVerifierProvider::from_certificate(&certificate)?;
        self.verify(tsa_certificate, &provider)
    }

    /// As [`verify`](Self::verify), with `H` the one hash a certificate identifier may use:
    /// SHA-1 for a token with the signing-certificate attribute alone, the `hashAlgorithm`
    /// of its identifier for one with signing-certificate-v2 alone.
    ///
    /// # Errors
    /// Those of [`verify`](Self::verify); [`TspError::CertificateHashAlgorithm`] is an
    /// identifier under another hash.
    pub fn verify_as<H, P>(&self, tsa_certificate: &[u8], provider: &P) -> Result<(), TspError>
    where
        H: HashOneShot + HashAlgParams + AlgorithmOID,
        P: ContentVerifierProvider,
    {
        self.verify_with(tsa_certificate, provider, digest_as::<H>)
    }

    /// [`verify`](Self::verify) with the certificate's hash from `certificate_digest`, which
    /// is given the identifier's hash algorithm.
    fn verify_with<P: ContentVerifierProvider>(
        &self,
        tsa_certificate: &[u8],
        provider: &P,
        certificate_digest: impl Fn(
            &AlgorithmIdentifier<'_>,
            &[u8],
            &mut [u8; MAX_DIGEST_LEN],
        ) -> Result<usize, PkixError>,
    ) -> Result<(), TspError> {
        let certificate = Certificate::from_der(tsa_certificate)?;
        check_tsa_certificate(&certificate)?;
        self.signed_data.verify_signer(&self.signer, provider)?;

        let identified = |algorithm: &AlgorithmIdentifier<'_>,
                          cert_hash: &[u8],
                          issuer_serial: &Option<IssuerSerial<'_>>|
         -> Result<(), TspError> {
            let mut digest = [0u8; MAX_DIGEST_LEN];
            let len =
                certificate_digest(algorithm, tsa_certificate, &mut digest).map_err(
                    |e| match e {
                        PkixError::AlgorithmMismatch => TspError::CertificateHashAlgorithm,
                        e => e.into(),
                    },
                )?;
            let hash_matches = cert_hash == digest.get(..len).unwrap_or(&[]);
            let names_it = issuer_serial.as_ref().is_none_or(|is| is.names(&certificate));
            if hash_matches && names_it {
                Ok(())
            } else {
                Err(TspError::SigningCertificateMismatch)
            }
        };

        // RFC 5035 Section 2: "If both attributes exist in a single message, they are
        // independently evaluated."
        let v1 = self.signing_certificate()?;
        let v2 = self.signing_certificate_v2()?;
        if v1.is_none() && v2.is_none() {
            return Err(TspError::MissingSigningCertificate);
        }
        if let Some(value) = v1 {
            let first = value.certs.iter().next().ok_or(TspError::MissingSigningCertificate)??;
            let sha1 = AlgorithmIdentifier::new(ID_SHA1);
            identified(&sha1, first.cert_hash.as_bytes(), &first.issuer_serial)?;
        }
        if let Some(value) = v2 {
            let first = value.certs.iter().next().ok_or(TspError::MissingSigningCertificate)??;
            identified(&first.hash_algorithm, first.cert_hash.as_bytes(), &first.issuer_serial)?;
        }
        Ok(())
    }
}

/// The one value of the attribute of type `id` among `attributes`, if there is one. RFC
/// 2634 Section 5.4: "A SignerInfo MUST NOT include multiple instances of the
/// SigningCertificate attribute", which "MUST include only a single instance of
/// AttributeValue".
fn single_attribute_value<'a>(
    attributes: &SignedAttributes<'a>,
    id: &Oid<'_>,
) -> Result<Option<Any<'a>>, TspError> {
    let mut found: Option<Attribute<'a>> = None;
    for attribute in attributes.iter() {
        let attribute = attribute?;
        if attribute.attr_type == *id {
            if found.is_some() {
                return Err(TspError::RepeatedSigningCertificate);
            }
            found = Some(attribute);
        }
    }
    match found {
        Some(attribute) => Ok(Some(attribute.single_value()?)),
        None => Ok(None),
    }
}

/// Checks that `certificate` is a TSA's, as RFC 3161 Section 2.3 has it: "The corresponding
/// certificate MUST contain only one instance of the extended key usage field extension ..
/// with KeyPurposeID having value: id-kp-timeStamping. This extension MUST be critical."
///
/// # Errors
/// [`TspError::ExtendedKeyUsage`] if the extension is absent, not critical, or lists
/// anything but that one purpose, and [`TspError::Asn1`] if the extensions do not decode.
pub fn check_tsa_certificate(certificate: &Certificate<'_>) -> Result<(), TspError> {
    let extensions = certificate.extensions().ok_or(TspError::ExtendedKeyUsage)?;
    let extension = extensions.get(&ID_CE_EXT_KEY_USAGE)?.ok_or(TspError::ExtendedKeyUsage)?;
    if !extension.critical {
        return Err(TspError::ExtendedKeyUsage);
    }
    let usage: ExtendedKeyUsage<'_> = extension.value()?;
    let mut purposes = usage.iter();
    match (purposes.next(), purposes.next()) {
        (Some(purpose), None) => {
            if purpose? == ID_KP_TIME_STAMPING {
                Ok(())
            } else {
                Err(TspError::ExtendedKeyUsage)
            }
        }
        _ => Err(TspError::ExtendedKeyUsage),
    }
}
