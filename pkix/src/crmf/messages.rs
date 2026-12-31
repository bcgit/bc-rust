//! The certificate request message, RFC 4211 Sections 3 and 5.

use crate::asn1::{
    Any, Asn1, BitString, Config, Decode, Encode, Int, OID, SequenceOf, SequenceOfIter,
    SliceReader, WithRaw, encode_to_slice,
};
use crate::x509::{AlgorithmIdentifier, Extensions, Name, SubjectPublicKeyInfo, Time, Version};

use crate::crmf::controls::Controls;
use crate::crmf::error::CRMFError;
use crate::crmf::pop::ProofOfPossession;
use crate::crmf::reg_info::RegInfo;

/// Decodes the whole of `der` as one `T` under strict DER.
pub(in crate::crmf) fn decode_whole<'a, T: Decode<'a>>(der: &'a [u8]) -> Result<T, CRMFError> {
    let mut reader = SliceReader::new(der, &Config::DER);
    let value = reader.read::<T>()?;
    reader.finish()?;
    Ok(value)
}

/// Writes the DER of `value` into the front of `out`, zeroized first, and returns its length.
pub(in crate::crmf) fn encode_whole<T: Encode>(
    value: &T,
    out: &mut [u8],
) -> Result<usize, CRMFError> {
    out.fill(0);
    Ok(encode_to_slice(value, out)?.len())
}

/// `CertReqMessages ::= SEQUENCE SIZE (1..MAX) OF CertReqMsg` (RFC 4211 Section 3).
#[derive(Asn1, Clone, Debug)]
#[asn1(transparent, constraint = "SIZE (1..MAX)")]
pub struct CertReqMessages<'a>(pub SequenceOf<'a, CertReqMsg<'a>>);

impl<'a> CertReqMessages<'a> {
    /// The messages, in order.
    pub fn iter(&self) -> SequenceOfIter<'a, CertReqMsg<'a>> {
        self.0.iter()
    }

    /// The number of elements.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there are no elements.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The messages of a slice, which must not be empty, borrowed from it.
    pub const fn from_slice(messages: &'a [CertReqMsg<'a>]) -> Self {
        CertReqMessages(SequenceOf::from_slice(messages))
    }

    /// Decodes a DER `CertReqMessages`, the whole of `der`. Each message is decoded, and its
    /// request held to the DER form, as it is read from the list.
    ///
    /// # Errors
    /// [`CRMFError::ASN1`] for anything the strict DER rules refuse and trailing bytes.
    pub fn from_der(der: &'a [u8]) -> Result<Self, CRMFError> {
        decode_whole(der)
    }

    /// As [`from_der`](Self::from_der) under the caller's ASN.1 configuration. A proof of
    /// possession in a request read in another encoding is checked over its DER form.
    ///
    /// # Errors
    /// Those of [`from_der`](Self::from_der), less what `config` tolerates.
    pub fn from_ber_with(ber: &'a [u8], config: &Config) -> Result<Self, CRMFError> {
        let mut reader = SliceReader::new(ber, config);
        let value = reader.read::<Self>()?;
        reader.finish()?;
        Ok(value)
    }

    /// Writes the DER encoding into the front of `out`, zeroized first, and returns its
    /// length.
    ///
    /// # Errors
    /// [`CRMFError::ASN1`] if `out` is too small or there are no messages.
    pub fn encode_out(&self, out: &mut [u8]) -> Result<usize, CRMFError> {
        encode_whole(self, out)
    }

    /// The DER encoding: [`encode_out`](Self::encode_out) into a buffer sized here.
    ///
    /// # Errors
    /// [`CRMFError::ASN1`] if there are no messages or a value cannot be encoded.
    #[cfg(feature = "alloc")]
    pub fn encode(&self) -> Result<alloc::vec::Vec<u8>, CRMFError> {
        Ok(crate::asn1::encode_to_vec(self)?)
    }
}

/// `CertReqMsg ::= SEQUENCE { certReq CertRequest, popo ProofOfPossession OPTIONAL, regInfo
/// SEQUENCE SIZE(1..MAX) OF AttributeTypeAndValue OPTIONAL }` (RFC 4211 Section 3).
///
/// Made with a [`CertReqMsgBuilder`](crate::crmf::CertReqMsgBuilder); read with
/// [`from_der`](Self::from_der), and its proof of possession checked with
/// [`verify_pop_signature`](Self::verify_pop_signature).
#[derive(Asn1, Clone, Debug)]
pub struct CertReqMsg<'a> {
    /// "The template of the certificate being requested", with the bytes a proof of
    /// possession signs when decoded.
    pub cert_req: WithRaw<'a, CertRequest<'a>>,
    /// "The value used to demonstrate that the entity that will be identified as the Subject
    /// of the certificate is actually in possession of the corresponding private key".
    pub popo: Option<ProofOfPossession<'a>>,
    /// "Supplementary information relating to the context of the certificate request".
    pub reg_info: Option<RegInfo<'a>>,
}

impl<'a> CertReqMsg<'a> {
    /// Decodes a DER `CertReqMsg`, the whole of `der`, its request, which the proof of
    /// possession is over, held to the DER form ([`WithRaw`](crate::asn1::WithRaw)).
    ///
    /// # Errors
    /// [`CRMFError::ASN1`] for anything the strict DER rules refuse and trailing bytes.
    pub fn from_der(der: &'a [u8]) -> Result<Self, CRMFError> {
        decode_whole(der)
    }

    /// As [`from_der`](Self::from_der) under the caller's ASN.1 configuration. A proof of
    /// possession in a request read in another encoding is checked over its DER form.
    ///
    /// # Errors
    /// Those of [`from_der`](Self::from_der), less what `config` tolerates.
    pub fn from_ber_with(ber: &'a [u8], config: &Config) -> Result<Self, CRMFError> {
        let mut reader = SliceReader::new(ber, config);
        let value = reader.read::<Self>()?;
        reader.finish()?;
        Ok(value)
    }

    /// The request.
    pub fn cert_request(&self) -> &CertRequest<'a> {
        &self.cert_req.value
    }

    /// The certificate template.
    pub fn cert_template(&self) -> &CertTemplate<'a> {
        &self.cert_req.value.cert_template
    }
}

/// `CertRequest ::= SEQUENCE { certReqId INTEGER, certTemplate CertTemplate, controls
/// Controls OPTIONAL }` (RFC 4211 Section 5).
#[derive(Asn1, Clone, Debug)]
pub struct CertRequest<'a> {
    /// "An integer value that is used by the certificate requestor to associate a specific
    /// certificate request with a certificate response".
    pub cert_req_id: Int<'a>,
    /// "A template of an X.509 certificate".
    pub cert_template: CertTemplate<'a>,
    /// "Attributes that are not part of the certificate, but control the context in which
    /// the certificate is to be issued".
    pub controls: Option<Controls<'a>>,
}

/// `CertTemplate` (RFC 4211 Section 5): the fields of the certificate asked for, each
/// optional. The module's tags are implicit, so the two names and the times, being CHOICEs,
/// are tagged explicitly.
///
/// "With the exception of the publicKey field, the CA/RA is permitted to alter any requested
/// field."
#[derive(Asn1, Clone, Debug, Default)]
pub struct CertTemplate<'a> {
    /// `[0] Version OPTIONAL`: "MUST be 2 if supplied. It SHOULD be omitted."
    #[asn1(implicit = 0)]
    pub version: Option<Version>,
    /// `[1] INTEGER OPTIONAL`: "MUST be omitted" in a request; a revocation request names
    /// the certificate with it.
    #[asn1(implicit = 1)]
    pub serial_number: Option<Int<'a>>,
    /// `[2] AlgorithmIdentifier OPTIONAL`: "MUST be omitted".
    #[asn1(implicit = 2)]
    pub signing_alg: Option<AlgorithmIdentifier<'a>>,
    /// `[3] Name OPTIONAL`: the CA asked to issue, "normally omitted".
    #[asn1(explicit = 3)]
    pub issuer: Option<Name<'a>>,
    /// `[4] OptionalValidity OPTIONAL`.
    #[asn1(implicit = 4)]
    pub validity: Option<OptionalValidity>,
    /// `[5] Name OPTIONAL`: "the suggested name for the requestor".
    #[asn1(explicit = 5)]
    pub subject: Option<Name<'a>>,
    /// `[6] SubjectPublicKeyInfo OPTIONAL`: "MUST be filled in if the requestor generates
    /// its own key".
    #[asn1(implicit = 6)]
    pub public_key: Option<SubjectPublicKeyInfo<'a>>,
    /// `[7] UniqueIdentifier OPTIONAL`: "MUST be omitted".
    #[asn1(implicit = 7)]
    pub issuer_uid: Option<BitString<'a>>,
    /// `[8] UniqueIdentifier OPTIONAL`: "MUST be omitted".
    #[asn1(implicit = 8)]
    pub subject_uid: Option<BitString<'a>>,
    /// `[9] Extensions OPTIONAL`: "extensions that the requestor wants to have placed in the
    /// certificate".
    #[asn1(implicit = 9)]
    pub extensions: Option<Extensions<'a>>,
}

impl<'a> CertTemplate<'a> {
    /// A template with every field absent.
    pub const fn new() -> Self {
        CertTemplate {
            version: None,
            serial_number: None,
            signing_alg: None,
            issuer: None,
            validity: None,
            subject: None,
            public_key: None,
            issuer_uid: None,
            subject_uid: None,
            extensions: None,
        }
    }

    /// Asks for `subject` as the certificate's subject.
    pub fn with_subject(mut self, subject: Name<'a>) -> Self {
        self.subject = Some(subject);
        self
    }

    /// Gives the public key to be certified.
    pub fn with_public_key(mut self, public_key: SubjectPublicKeyInfo<'a>) -> Self {
        self.public_key = Some(public_key);
        self
    }

    /// Names the CA asked to issue.
    pub fn with_issuer(mut self, issuer: Name<'a>) -> Self {
        self.issuer = Some(issuer);
        self
    }

    /// Asks for a validity period.
    pub fn with_validity(mut self, validity: OptionalValidity) -> Self {
        self.validity = Some(validity);
        self
    }

    /// Asks for `extensions`.
    pub fn with_extensions(mut self, extensions: Extensions<'a>) -> Self {
        self.extensions = Some(extensions);
        self
    }

    /// Names a certificate by `serial_number`, as a revocation request does with the
    /// issuer.
    pub fn with_serial_number(mut self, serial_number: Int<'a>) -> Self {
        self.serial_number = Some(serial_number);
        self
    }
}

/// `OptionalValidity ::= SEQUENCE { notBefore [0] Time OPTIONAL, notAfter [1] Time OPTIONAL }`
/// (RFC 4211 Section 5): "at least one MUST be present", and a value with neither does not
/// decode or encode.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
#[asn1(validate = one_time_is_present)]
pub struct OptionalValidity {
    /// "The requested start time of the certificate".
    #[asn1(explicit = 0)]
    pub not_before: Option<Time>,
    /// "The requested expiration time of the certificate".
    #[asn1(explicit = 1)]
    pub not_after: Option<Time>,
}

fn one_time_is_present(validity: &OptionalValidity) -> bool {
    validity.not_before.is_some() || validity.not_after.is_some()
}

/// `AttributeTypeAndValue ::= SEQUENCE { type OBJECT IDENTIFIER, value ANY DEFINED BY type }`
/// (RFC 4211 Section 5), a control or a piece of registration information.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct AttributeTypeAndValue<'a> {
    /// What `value` is.
    pub r#type: OID<'a>,
    /// The value, as encoded.
    pub value: Any<'a>,
}
