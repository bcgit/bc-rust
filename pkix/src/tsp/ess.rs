//! The signing-certificate attributes, RFC 2634 Section 5.4 and RFC 5035 Sections 3 and 4.

use crate::asn1::{Any, Asn1, Int, OctetString, SequenceOf};
use crate::operator::oid::ID_SHA256;
use crate::x509::{AlgorithmIdentifier, Certificate, GeneralName, GeneralNames};

/// `IssuerSerial ::= SEQUENCE { issuer GeneralNames, serialNumber CertificateSerialNumber }`
/// (RFC 2634 Section 5.4.1). For a public key certificate "the issuer MUST contain only the
/// issuer name from the certificate encoded in the directoryName choice of GeneralNames".
#[derive(Asn1, Clone, Debug)]
pub struct IssuerSerial<'a> {
    /// The issuer.
    pub issuer: GeneralNames<'a>,
    /// The certificate's serial number.
    pub serial_number: Int<'a>,
}

impl IssuerSerial<'_> {
    /// Whether this names `certificate`: one `directoryName` equal to its issuer, and its
    /// serial number.
    ///
    /// An issuer that does not decode names no certificate.
    pub fn names(&self, certificate: &Certificate<'_>) -> bool {
        let tbs = certificate.tbs();
        let mut names = self.issuer.iter();
        let issuer_matches = matches!(
            (names.next(), names.next()),
            (Some(Ok(GeneralName::DirectoryName(name))), None) if name == tbs.issuer
        );
        issuer_matches && self.serial_number == tbs.serial_number
    }
}

/// `ESSCertID ::= SEQUENCE { certHash Hash, issuerSerial IssuerSerial OPTIONAL }` (RFC 2634
/// Section 5.4.1), `certHash` being the SHA-1 hash "computed over the entire DER encoded
/// certificate including the signature".
#[derive(Asn1, Clone, Debug)]
pub struct ESSCertID<'a> {
    /// The SHA-1 hash of the certificate.
    pub cert_hash: OctetString<'a>,
    /// The certificate's issuer and serial number.
    pub issuer_serial: Option<IssuerSerial<'a>>,
}

/// `SigningCertificate ::= SEQUENCE { certs SEQUENCE OF ESSCertID, policies SEQUENCE OF
/// PolicyInformation OPTIONAL }` (RFC 2634 Section 5.4), the value of the
/// [`ID_AA_SIGNING_CERTIFICATE`](crate::tsp::oid::ID_AA_SIGNING_CERTIFICATE) attribute. "The
/// first certificate identified in the sequence of certificate identifiers MUST be the
/// certificate used to verify the signature."
#[derive(Asn1, Clone, Debug)]
pub struct SigningCertificate<'a> {
    /// The certificate identifiers.
    pub certs: SequenceOf<'a, ESSCertID<'a>>,
    /// The certificate policies the signer asserts, each as encoded.
    pub policies: Option<SequenceOf<'a, Any<'a>>>,
}

/// `ESSCertIDv2 ::= SEQUENCE { hashAlgorithm AlgorithmIdentifier DEFAULT {algorithm
/// id-sha256}, certHash Hash, issuerSerial IssuerSerial OPTIONAL }` (RFC 5035 Section 4),
/// `certHash` being computed over the entire DER-encoded certificate with `hashAlgorithm`
/// (erratum 2364).
#[derive(Asn1, Clone, Debug)]
pub struct ESSCertIDv2<'a> {
    /// The hash algorithm, SHA-256 when absent.
    #[asn1(default = AlgorithmIdentifier::new(ID_SHA256), tolerate(encoded_default))]
    pub hash_algorithm: AlgorithmIdentifier<'a>,
    /// The hash of the certificate.
    pub cert_hash: OctetString<'a>,
    /// The certificate's issuer and serial number.
    pub issuer_serial: Option<IssuerSerial<'a>>,
}

/// `SigningCertificateV2 ::= SEQUENCE { certs SEQUENCE OF ESSCertIDv2, policies SEQUENCE OF
/// PolicyInformation OPTIONAL }` (RFC 5035 Section 3), the value of the
/// [`ID_AA_SIGNING_CERTIFICATE_V2`](crate::tsp::oid::ID_AA_SIGNING_CERTIFICATE_V2)
/// attribute, read as [`SigningCertificate`] is.
#[derive(Asn1, Clone, Debug)]
pub struct SigningCertificateV2<'a> {
    /// The certificate identifiers.
    pub certs: SequenceOf<'a, ESSCertIDv2<'a>>,
    /// The certificate policies the signer asserts, each as encoded.
    pub policies: Option<SequenceOf<'a, Any<'a>>>,
}
