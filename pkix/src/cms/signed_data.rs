//! The signed-data content type, RFC 5652 Sections 3, 5 and 10.2.

use crate::asn1::codec::{Header, Identifier};
use crate::asn1::stream::{EventSource, StepKind, Tokenizer};
use crate::asn1::{
    Any, Asn1, Config, Decode, DecodeValue, EncodeValue, Error, ErrorKind, FixedTag,
    ImplicitStrings, Int, NO_IMPLICIT_STRINGS, NO_VALUES_AS_READ, OID, OctetString, Rules, SetOf,
    SetOfIter, SliceReader, Tag, Tolerance, Tolerances, ValueCount, ValuesAsRead, Writer,
    definite_out, has_constructed_strings, is_der_form_of_set, write_der_form_of_set,
};
use crate::x509::{
    AlgorithmIdentifier, Certificate, CertificateList, Name, SubjectPublicKeyInfo, TBSCertificate,
    Time, oid as x509_oid,
};

use crate::cms::error::CMSError;
use crate::cms::oid::{
    ID_CONTENT_TYPE, ID_CT_AUTH_DATA, ID_CT_AUTH_ENVELOPED_DATA, ID_ENCRYPTED_DATA,
    ID_ENVELOPED_DATA, ID_MESSAGE_DIGEST, ID_SIGNED_DATA, ID_SIGNING_TIME,
};

/// `ContentInfo ::= SEQUENCE { contentType ContentType, content [0] EXPLICIT ANY DEFINED BY
/// contentType }` (RFC 5652 Section 3), the outermost type of every CMS message.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct ContentInfo<'a> {
    /// The content type; [`ID_SIGNED_DATA`] for signed-data.
    pub content_type: OID<'a>,
    /// The content, as encoded.
    #[asn1(explicit = 0)]
    pub content: Any<'a>,
}

/// BER, "the CMS values are generated using ASN.1, using BER-encoding" (RFC 5652 Section 1),
/// with a message's certificates and CRLs in any order: a sender may keep an order that
/// means something to it, such as a chain's, and several profiles require that it does.
pub(in crate::cms) const ORDER_KEPT: Config =
    Config::BER.with_tolerances(Tolerances::NONE.with(Tolerance::UnsortedSetOf));

/// In an enveloped-data, an encrypted-data or an authenticated-enveloped-data, the
/// `encryptedContent [0] IMPLICIT OCTET STRING` of its `EncryptedContentInfo`, which a BER
/// writer puts in segments.
fn encrypted_content(path: &[Identifier]) -> bool {
    let sequence = Identifier { tag: Tag::SEQUENCE, constructed: true };
    let zero = Identifier { tag: Tag::context(0), constructed: true };
    path == [sequence, zero, sequence, sequence, zero]
}

/// In a signed-data, a signer's `signedAttrs [0]`, which is kept as it was read: the
/// signature is over it.
pub(crate) fn signed_attributes(path: &[Identifier]) -> bool {
    let sequence = Identifier { tag: Tag::SEQUENCE, constructed: true };
    let set = Identifier { tag: Tag::SET, constructed: true };
    let zero = Identifier { tag: Tag::context(0), constructed: true };
    path == [sequence, zero, sequence, set, sequence, zero]
}

/// In an authenticated-enveloped-data, `authAttrs [1]`, which is kept as it was read: it
/// is what the tag authenticates.
fn auth_attributes(path: &[Identifier]) -> bool {
    let sequence = Identifier { tag: Tag::SEQUENCE, constructed: true };
    let zero = Identifier { tag: Tag::context(0), constructed: true };
    let one = Identifier { tag: Tag::context(1), constructed: true };
    path == [sequence, zero, sequence, one]
}

/// In an authenticated-data, `authAttrs [2]`, which is kept as it was read: the MAC is
/// over it.
fn authenticated_attributes(path: &[Identifier]) -> bool {
    let sequence = Identifier { tag: Tag::SEQUENCE, constructed: true };
    let zero = Identifier { tag: Tag::context(0), constructed: true };
    let two = Identifier { tag: Tag::context(2), constructed: true };
    path == [sequence, zero, sequence, two]
}

/// Reads the content of a `ContentInfo` given without one, the whole of `ber`, as
/// [`ContentInfo::from_ber`] reads a message: `implicit` and `as_read` are given a path
/// from the content's own SEQUENCE.
pub(in crate::cms) fn bare_from_ber<'a, T: Decode<'a>>(
    ber: &'a [u8],
    scratch: &'a mut [u8],
    implicit: ImplicitStrings<'_>,
    as_read: ValuesAsRead<'_>,
) -> Result<T, CMSError> {
    fn read<'a, T: Decode<'a>>(ber: &'a [u8]) -> Result<T, CMSError> {
        let mut reader = SliceReader::new(ber, &ORDER_KEPT);
        let value = reader.read::<T>()?;
        reader.finish()?;
        Ok(value)
    }
    scratch.fill(0);
    if !has_constructed_strings(ber, &Config::BER, implicit)? {
        return read(ber);
    }
    let len = definite_out(ber, scratch, &Config::BER, implicit, as_read)?;
    read(scratch.get(..len).unwrap_or_default())
}

/// [`encrypted_content`] from the content's own SEQUENCE.
pub(in crate::cms) fn bare_encrypted_content(path: &[Identifier]) -> bool {
    let sequence = Identifier { tag: Tag::SEQUENCE, constructed: true };
    let zero = Identifier { tag: Tag::context(0), constructed: true };
    path == [sequence, sequence, zero]
}

impl<'a> SignedData<'a> {
    /// Decodes a `SignedData` that is not in a `ContentInfo`, the whole of `ber`, as the
    /// content of an enveloped-data of type `id-signedData` is. `scratch` is as
    /// [`ContentInfo::from_ber`] has it.
    ///
    /// # Errors
    /// As [`ContentInfo::from_ber`].
    pub fn from_ber(ber: &'a [u8], scratch: &'a mut [u8]) -> Result<Self, CMSError> {
        fn signed_attributes(path: &[Identifier]) -> bool {
            let sequence = Identifier { tag: Tag::SEQUENCE, constructed: true };
            let set = Identifier { tag: Tag::SET, constructed: true };
            let zero = Identifier { tag: Tag::context(0), constructed: true };
            path == [sequence, set, sequence, zero]
        }
        bare_from_ber(ber, scratch, NO_IMPLICIT_STRINGS, &signed_attributes)
    }

    /// As [`from_ber`](Self::from_ber), with `scratch` made the length the value needs.
    ///
    /// # Errors
    /// Those of [`from_ber`](Self::from_ber), less the one for a short `scratch`.
    #[cfg(feature = "alloc")]
    pub fn from_ber_vec_backed(
        ber: &'a [u8],
        scratch: &'a mut alloc::vec::Vec<u8>,
    ) -> Result<Self, CMSError> {
        scratch.clear();
        scratch.resize(crate::asn1::definite_len(ber.len()), 0);
        Self::from_ber(ber, scratch)
    }
}

impl<'a> ContentInfo<'a> {
    /// Decodes a `ContentInfo`, the whole of `ber`.
    ///
    /// A message whose strings are each in one piece, as DER has them, is read where it
    /// is, and `scratch` may be empty. One with a string in segments, as BER allows for
    /// content of any length, is written again into `scratch` with its strings whole and
    /// read there: [`definite_len`](crate::asn1::definite_len) of the message's length
    /// serves. `scratch` is zeroized first. A signer's signed attributes and the
    /// authenticated attributes are not written again but copied as they were read: what
    /// a sender wrote there that is not DER is verified over its DER form
    /// ([`SignedAttributes::is_der_form`] says whether it was).
    ///
    /// # Errors
    /// [`CMSError::ASN1`] for anything the BER rules refuse and trailing bytes, with
    /// [`ErrorKind::InsufficientSize`] for a `scratch` that is too short.
    pub fn from_ber(ber: &'a [u8], scratch: &'a mut [u8]) -> Result<Self, CMSError> {
        fn read<'a>(ber: &'a [u8]) -> Result<ContentInfo<'a>, CMSError> {
            let mut reader = SliceReader::new(ber, &Config::BER);
            let info = reader.read::<ContentInfo<'a>>()?;
            reader.finish()?;
            Ok(info)
        }
        scratch.fill(0);
        let info = read(ber)?;
        let id = &info.content_type;
        let encrypted = *id == ID_ENVELOPED_DATA
            || *id == ID_ENCRYPTED_DATA
            || *id == ID_CT_AUTH_ENVELOPED_DATA;
        let implicit: ImplicitStrings<'_> =
            if encrypted { &encrypted_content } else { NO_IMPLICIT_STRINGS };
        if !has_constructed_strings(ber, &Config::BER, implicit)? {
            return Ok(info);
        }
        let der: ValuesAsRead<'_> = if *id == ID_SIGNED_DATA {
            &signed_attributes
        } else if *id == ID_CT_AUTH_ENVELOPED_DATA {
            &auth_attributes
        } else if *id == ID_CT_AUTH_DATA {
            &authenticated_attributes
        } else {
            NO_VALUES_AS_READ
        };
        let len = definite_out(ber, scratch, &Config::BER, implicit, der)?;
        read(scratch.get(..len).unwrap_or_default())
    }

    /// As [`from_ber`](Self::from_ber), with `scratch` made the length the message needs.
    ///
    /// # Errors
    /// Those of [`from_ber`](Self::from_ber), less the one for a short `scratch`.
    #[cfg(feature = "alloc")]
    pub fn from_ber_vec_backed(
        ber: &'a [u8],
        scratch: &'a mut alloc::vec::Vec<u8>,
    ) -> Result<Self, CMSError> {
        scratch.clear();
        scratch.resize(crate::asn1::definite_len(ber.len()), 0);
        Self::from_ber(ber, scratch)
    }

    /// The content as signed-data.
    ///
    /// # Errors
    /// [`CMSError::NotSignedData`] if `contentType` is not `id-signedData`, [`CMSError::ASN1`]
    /// if the content is not a `SignedData`.
    pub fn signed_data(&self) -> Result<SignedData<'a>, CMSError> {
        if self.content_type != ID_SIGNED_DATA {
            return Err(CMSError::NotSignedData);
        }
        // The content is the SignedData TLV itself.
        let mut reader =
            SliceReader::with_base(self.content.raw(), self.content.header().offset(), &ORDER_KEPT);
        let signed_data = reader.read::<SignedData<'a>>()?;
        reader.finish()?;
        Ok(signed_data)
    }
}

/// `SignedData` (RFC 5652 Section 5.1).
///
/// The version is kept as encoded: Section 5.1 fixes it from the fields, but "all
/// implementations MUST gracefully handle unimplemented versions", so the parser does not
/// refuse one.
#[derive(Asn1, Clone, Debug)]
pub struct SignedData<'a> {
    /// `CMSVersion ::= INTEGER { v0(0), v1(1), v2(2), v3(3), v4(4), v5(5) }` (Section 10.2.5).
    #[asn1(constraint = "0..5")]
    pub version: u8,
    /// `DigestAlgorithmIdentifiers ::= SET OF DigestAlgorithmIdentifier`, the digest
    /// algorithms the signers use, possibly empty.
    pub digest_algorithms: SetOf<'a, AlgorithmIdentifier<'a>>,
    /// The signed content, or its type alone for an external signature (Section 5.2).
    pub encap_content_info: EncapsulatedContentInfo<'a>,
    /// `[0] IMPLICIT CertificateSet OPTIONAL` (Section 10.2.3), in the order the message has
    /// them, which need not be DER's.
    #[asn1(implicit = 0, tolerate(unsorted_set_of))]
    pub certificates: Option<SetOf<'a, CertificateChoices<'a>>>,
    /// `[1] IMPLICIT RevocationInfoChoices OPTIONAL` (Section 10.2.1), each as encoded.
    #[asn1(implicit = 1, tolerate(unsorted_set_of))]
    pub crls: Option<SetOf<'a, RevocationInfoChoice<'a>>>,
    /// `SignerInfos ::= SET OF SignerInfo`, possibly empty.
    pub signer_infos: SetOf<'a, SignerInfo<'a>>,
}

impl<'a> SignedData<'a> {
    /// The content octets, when the content is encapsulated; `None` for an external
    /// signature (Section 5.2).
    pub fn content(&self) -> Option<&'a [u8]> {
        self.encap_content_info.e_content.as_ref().map(OctetString::as_bytes)
    }

    /// The signers, in order.
    pub fn signers(&self) -> SetOfIter<'a, SignerInfo<'a>> {
        self.signer_infos.iter()
    }

    /// The first signer identified by `sid`, if there is one.
    ///
    /// # Errors
    /// [`CMSError::ASN1`] if a signer before the match does not decode.
    pub fn find_signer(
        &self,
        sid: &SignerIdentifier<'_>,
    ) -> Result<Option<SignerInfo<'a>>, CMSError> {
        for signer in self.signers() {
            let signer = signer?;
            if signer.sid == *sid {
                return Ok(Some(signer));
            }
        }
        Ok(None)
    }

    /// The first signer that names `certificate`, by its issuer and serial number or by its
    /// subject key identifier, if there is one. That the signer's key is the certificate's
    /// is for the signature to show.
    ///
    /// # Errors
    /// Those of [`find_signer`](Self::find_signer) and of
    /// [`SignerIdentifier::from_certificate_key_identifier`].
    pub fn find_signer_for(
        &self,
        certificate: &Certificate<'_>,
    ) -> Result<Option<SignerInfo<'a>>, CMSError> {
        let by_name = SignerIdentifier::from_certificate(certificate);
        let by_key = SignerIdentifier::from_certificate_key_identifier(certificate)?;
        for signer in self.signers() {
            let signer = signer?;
            if signer.sid == by_name || by_key.as_ref().is_some_and(|sid| signer.sid == *sid) {
                return Ok(Some(signer));
            }
        }
        Ok(None)
    }

    /// The X.509 certificates of the `certificates` field, in order, skipping the other
    /// certificate forms.
    pub fn certificates(&self) -> impl Iterator<Item = Result<Certificate<'a>, CMSError>> + '_ {
        self.certificates.iter().flat_map(|set| set.iter()).filter_map(|choice| match choice {
            Ok(CertificateChoices::Certificate(cert)) => Some(Ok(cert)),
            Ok(CertificateChoices::Unknown(_)) => None,
            Err(e) => Some(Err(e.into())),
        })
    }

    /// The CRLs of the `crls` field, in order, skipping the other revocation formats.
    pub fn crls(&self) -> impl Iterator<Item = Result<CertificateList<'a>, CMSError>> + '_ {
        self.crls.iter().flat_map(|set| set.iter()).filter_map(|choice| match choice {
            Ok(RevocationInfoChoice::CRL(crl)) => Some(Ok(crl)),
            Ok(RevocationInfoChoice::Unknown(_)) => None,
            Err(e) => Some(Err(e.into())),
        })
    }

    /// The certificate `sid` names among [`certificates`](Self::certificates): by issuer name
    /// and serial number, or by the value of its subjectKeyIdentifier extension (Section 5.3).
    ///
    /// # Errors
    /// [`CMSError::ASN1`] if a certificate or its extensions do not decode.
    pub fn find_certificate(
        &self,
        sid: &SignerIdentifier<'_>,
    ) -> Result<Option<Certificate<'a>>, CMSError> {
        find_certificate(&self.certificates, sid)
    }

    /// The one certificate for `key` among [`certificates`](Self::certificates), or `None`: for
    /// whoever asked for a certificate and looks for it in what came back.
    ///
    /// **Nothing says that it is good.** The certificates are under no signature but their own, and
    /// anyone can put one here. Validate its path, and check that it has the name and the
    /// extensions that are wanted.
    ///
    /// The key's algorithm identifier is compared too, as it is encoded.
    ///
    /// # Errors
    /// [`CMSError::SeveralCertificates`] if there are two for the key that are not the same, a
    /// renewed certificate beside the one before it: which one is meant is for the caller to
    /// decide, over [`certificates`](Self::certificates). [`CMSError::ASN1`] if any certificate
    /// does not decode, also when one for the key was found.
    pub fn find_unvalidated_certificate_for_key(
        &self,
        key: &SubjectPublicKeyInfo<'_>,
    ) -> Result<Option<Certificate<'a>>, CMSError> {
        let mut found: Option<Certificate<'a>> = None;
        for certificate in self.certificates() {
            let certificate = certificate?;
            if certificate.subject_public_key_info() != key {
                continue;
            }
            if found.as_ref().is_some_and(|first| *first != certificate) {
                return Err(CMSError::SeveralCertificates);
            }
            found = Some(certificate);
        }
        Ok(found)
    }
}

/// The X.509 certificate `sid` names among `certificates`.
pub(in crate::cms) fn find_certificate<'a>(
    certificates: &Option<SetOf<'a, CertificateChoices<'a>>>,
    sid: &SignerIdentifier<'_>,
) -> Result<Option<Certificate<'a>>, CMSError> {
    for choice in certificates.iter().flat_map(|set| set.iter()) {
        let CertificateChoices::Certificate(certificate) = choice? else { continue };
        let tbs = certificate.tbs();
        let found = match sid {
            SignerIdentifier::IssuerAndSerialNumber(ias) => {
                tbs.issuer == ias.issuer && tbs.serial_number == ias.serial_number
            }
            SignerIdentifier::SubjectKeyIdentifier(ski) => {
                subject_key_identifier(tbs)?.is_some_and(|value| value == *ski)
            }
        };
        if found {
            return Ok(Some(certificate));
        }
    }
    Ok(None)
}

/// `EncapsulatedContentInfo ::= SEQUENCE { eContentType ContentType, eContent [0] EXPLICIT
/// OCTET STRING OPTIONAL }` (RFC 5652 Section 5.2).
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct EncapsulatedContentInfo<'a> {
    /// The content's type; `id-data` for arbitrary octets.
    pub e_content_type: OID<'a>,
    /// The content, absent for an external signature.
    #[asn1(explicit = 0)]
    pub e_content: Option<OctetString<'a>>,
}

/// `CertificateChoices` (RFC 5652 Section 10.2.2): an X.509 certificate, or one of the
/// tagged alternatives (the obsolete extended certificate `[0]` and version 1 attribute
/// certificate `[1]`, the version 2 attribute certificate `[2]`, another format `[3]`) as
/// encoded.
#[derive(Asn1, Clone, Debug)]
#[asn1(extensible)]
// A certificate is 672 bytes of readers and slices against 72 for the raw alternative; with
// no heap there is nothing to box, and the set is read one element at a time.
#[allow(clippy::large_enum_variant)]
pub enum CertificateChoices<'a> {
    /// `certificate Certificate`.
    Certificate(Certificate<'a>),
    /// Any other alternative, with its tag.
    Unknown(Any<'a>),
}

/// `RevocationInfoChoice ::= CHOICE { crl CertificateList, other [1] IMPLICIT
/// OtherRevocationInfoFormat }` (RFC 5652 Section 10.2.1): a CRL, or another format as
/// encoded.
#[derive(Asn1, Clone, Debug)]
#[asn1(extensible)]
#[allow(clippy::large_enum_variant)]
pub enum RevocationInfoChoice<'a> {
    /// `crl CertificateList`.
    CRL(CertificateList<'a>),
    /// Any other alternative, with its tag.
    Unknown(Any<'a>),
}

/// `SignerInfo` (RFC 5652 Section 5.3).
///
/// Section 5.3 ties the version to the signer identifier's form: `1` with
/// `issuerAndSerialNumber`, `3` with `subjectKeyIdentifier`; another pairing is
/// [`ErrorKind::ConstraintViolated`](bouncycastle_pkix::asn1::ErrorKind::ConstraintViolated).
#[derive(Asn1, Clone, Debug)]
#[asn1(validate = version_matches_sid)]
pub struct SignerInfo<'a> {
    /// `CMSVersion`.
    #[asn1(constraint = "0..5")]
    pub version: u8,
    /// Which certificate holds the signer's key.
    pub sid: SignerIdentifier<'a>,
    /// The digest algorithm of the message-digest attribute, or of nothing when there are no
    /// signed attributes and the signature algorithm hashes for itself.
    pub digest_algorithm: AlgorithmIdentifier<'a>,
    /// `[0] IMPLICIT SignedAttributes OPTIONAL`, "MUST be present if the content type of the
    /// EncapsulatedContentInfo value being signed is not id-data".
    #[asn1(implicit = 0)]
    pub signed_attrs: Option<SignedAttributes<'a>>,
    /// The signature algorithm.
    pub signature_algorithm: AlgorithmIdentifier<'a>,
    /// `SignatureValue ::= OCTET STRING`, in the signature algorithm's form.
    pub signature: OctetString<'a>,
    /// `[1] IMPLICIT UnsignedAttributes OPTIONAL`.
    #[asn1(implicit = 1)]
    pub unsigned_attrs: Option<SetOf<'a, Attribute<'a>>>,
}

fn version_matches_sid(signer: &SignerInfo<'_>) -> bool {
    match signer.sid {
        SignerIdentifier::IssuerAndSerialNumber(_) => signer.version == 1,
        SignerIdentifier::SubjectKeyIdentifier(_) => signer.version == 3,
    }
}

/// `SignerIdentifier ::= CHOICE { issuerAndSerialNumber IssuerAndSerialNumber,
/// subjectKeyIdentifier [0] SubjectKeyIdentifier }` (RFC 5652 Section 5.3).
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub enum SignerIdentifier<'a> {
    /// The certificate by its issuer's name and its serial number.
    IssuerAndSerialNumber(IssuerAndSerialNumber<'a>),
    /// The certificate by the value of its subjectKeyIdentifier extension.
    #[asn1(implicit = 0)]
    SubjectKeyIdentifier(OctetString<'a>),
}

impl<'a> SignerIdentifier<'a> {
    /// The identifier that names `certificate` by its issuer and serial number, the form
    /// every certificate has; [`SignedData::find_certificate`] finds the certificate by it.
    pub fn from_certificate(certificate: &Certificate<'a>) -> Self {
        let tbs = certificate.tbs();
        SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
            issuer: tbs.issuer.clone(),
            serial_number: tbs.serial_number.clone(),
        })
    }

    /// The identifier that names `certificate` by the value of its subjectKeyIdentifier
    /// extension (RFC 5280 Section 4.2.1.2), or `None` if it has no such extension.
    ///
    /// # Errors
    /// [`CMSError::ASN1`] if the certificate's extensions, or that one's value, do not decode.
    pub fn from_certificate_key_identifier(
        certificate: &Certificate<'a>,
    ) -> Result<Option<Self>, CMSError> {
        Ok(subject_key_identifier(certificate.tbs())?.map(SignerIdentifier::SubjectKeyIdentifier))
    }
}

/// The value of `tbs`'s subjectKeyIdentifier extension, if it has one.
fn subject_key_identifier<'a>(
    tbs: &TBSCertificate<'a>,
) -> Result<Option<OctetString<'a>>, CMSError> {
    let Some(extensions) = &tbs.extensions else { return Ok(None) };
    match extensions.get(&x509_oid::ID_CE_SUBJECT_KEY_IDENTIFIER)? {
        Some(extension) => Ok(Some(extension.value()?)),
        None => Ok(None),
    }
}

/// `IssuerAndSerialNumber ::= SEQUENCE { issuer Name, serialNumber CertificateSerialNumber }`
/// (RFC 5652 Section 10.2.4).
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct IssuerAndSerialNumber<'a> {
    /// The issuer's distinguished name.
    pub issuer: Name<'a>,
    /// The certificate's serial number.
    pub serial_number: Int<'a>,
}

/// `Attribute ::= SEQUENCE { attrType OBJECT IDENTIFIER, attrValues SET OF AttributeValue }`
/// (RFC 5652 Section 5.3).
#[derive(Asn1, Clone, Debug)]
pub struct Attribute<'a> {
    /// The attribute's type.
    pub attr_type: OID<'a>,
    /// Its values, each as encoded.
    pub attr_values: SetOf<'a, Any<'a>>,
}

impl<'a> Attribute<'a> {
    /// The one value of an attribute that must have exactly one, as the content-type and
    /// message-digest attributes must (Sections 11.1 and 11.2).
    ///
    /// # Errors
    /// [`CMSError::AttributeValueCount`] for none or several, [`CMSError::ASN1`] if the value
    /// does not decode.
    pub fn single_value(&self) -> Result<Any<'a>, CMSError> {
        if self.attr_values.len() != 1 {
            return Err(CMSError::AttributeValueCount);
        }
        match self.attr_values.iter().next() {
            Some(value) => Ok(value?),
            None => Err(CMSError::AttributeValueCount),
        }
    }
}

/// `SignedAttributes ::= SET SIZE (1..MAX) OF Attribute` (RFC 5652 Section 5.3), "MUST be DER
/// encoded", with its octets kept as they were read for the signature: Section 5.4 signs
/// "the complete DER encoding of the SignedAttrs value" under the universal `SET` tag, not
/// the `[0]` tag the message carries.
///
/// A message read under BER may have them in another encoding, as some signers write them.
/// What is verified is then their DER form ([`write_der_for_signature`]), which is what a
/// signer that kept to Section 5.4 signed whatever it put in the message.
///
/// [`write_der_for_signature`]: Self::write_der_for_signature
#[derive(Clone, Debug)]
pub struct SignedAttributes<'a> {
    set: SetOf<'a, Attribute<'a>>,
    /// The octets of the header as it was read, under whatever tag.
    header: &'a [u8],
    contents: &'a [u8],
}

impl<'a> SignedAttributes<'a> {
    /// The attributes, in the order the message has them.
    pub fn iter(&self) -> SetOfIter<'a, Attribute<'a>> {
        self.set.iter()
    }

    /// The number of attributes, at least one.
    pub fn len(&self) -> usize {
        self.set.len()
    }

    /// Never true for a decoded value; here for the collection shape.
    pub fn is_empty(&self) -> bool {
        self.set.is_empty()
    }

    /// The content octets, as encoded.
    pub fn contents(&self) -> &'a [u8] {
        self.contents
    }

    /// The first attribute of type `id`, if present.
    ///
    /// # Errors
    /// [`CMSError::ASN1`] if an attribute before it does not decode.
    pub fn get(&self, id: &OID<'_>) -> Result<Option<Attribute<'a>>, CMSError> {
        for attribute in self.iter() {
            let attribute = attribute?;
            if attribute.attr_type == *id {
                return Ok(Some(attribute));
            }
        }
        Ok(None)
    }

    /// The attribute of type `id`, which the set may hold once: Sections 11.1 to 11.3 each
    /// have that the attributes "MUST NOT include multiple instances" of theirs, or "MUST
    /// include only one instance".
    pub(in crate::cms) fn only(
        &self,
        id: &OID<'_>,
        name: &'static str,
    ) -> Result<Option<Attribute<'a>>, CMSError> {
        let mut found = None;
        for attribute in self.iter() {
            let attribute = attribute?;
            if attribute.attr_type == *id {
                if found.is_some() {
                    return Err(CMSError::RepeatedAttribute(name));
                }
                found = Some(attribute);
            }
        }
        Ok(found)
    }

    /// The content-type attribute's value (Section 11.1).
    ///
    /// # Errors
    /// [`CMSError::MissingAttribute`] if absent, [`CMSError::RepeatedAttribute`] if there
    /// is a second, [`CMSError::AttributeValueCount`] if it has
    /// other than one value, [`CMSError::ASN1`] if the value is not an OBJECT IDENTIFIER.
    pub fn content_type(&self) -> Result<OID<'a>, CMSError> {
        let attribute = self
            .only(&ID_CONTENT_TYPE, "content-type")?
            .ok_or(CMSError::MissingAttribute("content-type"))?;
        decode_value(&attribute.single_value()?, self.is_der_form())
    }

    /// The signing-time attribute's value (Section 11.3), if the signer gave one: the time
    /// at which the signer "(purportedly) performed the signing process".
    ///
    /// # Errors
    /// [`CMSError::RepeatedAttribute`] if there is a second,
    /// [`CMSError::AttributeValueCount`] if it has other than one value, [`CMSError::ASN1`]
    /// if the value is not a `Time`.
    pub fn signing_time(&self) -> Result<Option<Time>, CMSError> {
        match self.only(&ID_SIGNING_TIME, "signing-time")? {
            Some(attribute) => {
                Ok(Some(decode_value(&attribute.single_value()?, self.is_der_form())?))
            }
            None => Ok(None),
        }
    }

    /// The message-digest attribute's value (Section 11.2).
    ///
    /// # Errors
    /// [`CMSError::MissingAttribute`] if absent, [`CMSError::RepeatedAttribute`] if there
    /// is a second, [`CMSError::AttributeValueCount`] if it has
    /// other than one value, [`CMSError::ASN1`] if the value is not an OCTET STRING.
    pub fn message_digest(&self) -> Result<OctetString<'a>, CMSError> {
        let attribute = self
            .only(&ID_MESSAGE_DIGEST, "message-digest")?
            .ok_or(CMSError::MissingAttribute("message-digest"))?;
        decode_value(&attribute.single_value()?, self.is_der_form())
    }

    /// Whether the attributes are in DER as they were read, the order of the set included.
    pub fn is_der_form(&self) -> bool {
        is_der_form_of_set(self.contents, &Config::BER)
    }

    /// Whether the attributes as they were read are their DER encoding, the length octets
    /// of their header included: [`as_read_for_signature`](Self::as_read_for_signature) is
    /// then what [`write_der_for_signature`](Self::write_der_for_signature) writes.
    pub(crate) fn is_der_as_read(&self) -> bool {
        let (der, der_len) = self.header_for_signature();
        self.header.get(1..) == der.get(1..der_len) && self.is_der_form()
    }

    /// Hands `sink` the DER encoding the signature covers, the attributes under the `SET`
    /// tag (Section 5.4), a piece at a time: what was read if that is DER, and otherwise its
    /// DER form as [`write_der_form`](crate::asn1::write_der_form) has it, the attributes
    /// put in order.
    ///
    /// # Errors
    /// [`CMSError::ASN1`] as [`write_der_form`](crate::asn1::write_der_form), for
    /// attributes that are not DER.
    pub fn write_der_for_signature(&self, sink: &mut dyn FnMut(&[u8])) -> Result<(), CMSError> {
        if self.is_der_form() {
            let (header, header_len) = self.header_for_signature();
            sink(header.get(..header_len).unwrap_or(&[]));
            sink(self.contents);
            return Ok(());
        }
        Ok(write_der_form_of_set(self.contents, &Config::BER, sink)?)
    }

    /// The attributes under the `SET` tag with the length and the contents they were read
    /// with, in pieces: what a signer that did not write DER, and signed what it wrote,
    /// has signed.
    pub(crate) fn as_read_for_signature(&self) -> [&'a [u8]; 4] {
        let length = self.header.get(1..).unwrap_or(&[]);
        // An indefinite length is the one octet, and the contents then end in two zeros.
        let end: &[u8] = if length == [0x80] { &[0, 0] } else { &[] };
        [&[0x31], length, self.contents, end]
    }

    /// The `SET` header that, followed by [`contents`](Self::contents), is the DER encoding
    /// the signature covers (Section 5.4) when the attributes are in DER
    /// ([`is_der_form`](Self::is_der_form)); at most 6 octets.
    pub fn header_for_signature(&self) -> ([u8; 6], usize) {
        let mut header = [0u8; 6];
        let mut writer = Writer::new(&mut header);
        let len = u64::try_from(self.contents.len()).unwrap_or(u64::MAX);
        // A 6-byte buffer holds a tag and a length up to 2^32 - 1; a longer contents slice
        // cannot be decoded by the `asn1` module, so the header always fits.
        let _ = writer.write_header(Identifier { tag: Tag::SET, constructed: true }, len);
        let written = writer.position();
        (header, written)
    }

    /// Writes the DER encoding the signature covers, the attributes under the `SET` tag, into
    /// the front of `out`, zeroized first, and returns its length.
    ///
    /// # Errors
    /// [`CMSError::ASN1`] with
    /// [`ErrorKind::InsufficientSize`](bouncycastle_pkix::asn1::ErrorKind::InsufficientSize) if `out`
    /// is too small, with nothing written.
    pub fn der_for_signature(&self, out: &mut [u8]) -> Result<usize, CMSError> {
        out.fill(0);
        let mut required = 0usize;
        self.write_der_for_signature(&mut |piece| {
            let end = required.saturating_add(piece.len());
            if let Some(dst) = out.get_mut(required..end) {
                dst.copy_from_slice(piece);
            }
            required = end;
        })?;
        if required > out.len() {
            out.fill(0);
            return Err(Error::new(ErrorKind::InsufficientSize { required }, 0).into());
        }
        Ok(required)
    }
}

/// `value` as a `T`, under DER when the attributes it is of are in it.
fn decode_value<'a, T: crate::asn1::Decode<'a>>(value: &Any<'a>, der: bool) -> Result<T, CMSError> {
    let config = if der { &Config::DER } else { &Config::BER };
    let mut reader = SliceReader::with_base(value.raw(), value.header().offset(), config);
    let decoded = reader.read::<T>()?;
    reader.finish()?;
    Ok(decoded)
}

impl PartialEq for SignedAttributes<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.contents == other.contents
    }
}

impl Eq for SignedAttributes<'_> {}

impl FixedTag for SignedAttributes<'_> {
    const TAG: Tag = Tag::SET;
    const CONSTRUCTED: bool = true;
}

impl<'a> DecodeValue<'a> for SignedAttributes<'a> {
    fn decode_value(header: &Header<'a>, contents: &mut SliceReader<'a>) -> Result<Self, Error> {
        if !header.constructed() {
            return Err(Error::new(ErrorKind::WrongUniversalForm, header.offset()));
        }
        let offset = contents.offset();
        // "SignedAttributes MUST be DER encoded, even if the rest of the structure is BER
        // encoded" (Section 5.3), and the same of AuthAttributes (RFC 5083 Section 2.1).
        // Under BER what a signer wrote otherwise is read, in the order it has, and it is
        // the DER form that is verified.
        let config = match contents.config().rules() {
            Rules::DER => contents.config().clone(),
            Rules::BER => {
                let tolerances = contents.config().tolerances().clone();
                contents.config().clone().with_tolerances(tolerances.with(Tolerance::UnsortedSetOf))
            }
        };
        let raw = contents.read_contents()?;
        let mut values = Tokenizer::<32>::new(config.clone().with_value_count(ValueCount::Many));
        let mut used = 0;
        loop {
            let step = values.step(raw.get(used..).unwrap_or(&[]), true)?;
            used += step.consumed;
            if matches!(step.kind, StepKind::Done) {
                break;
            }
        }
        let mut inner = SliceReader::with_base(raw, offset, &config);
        let set = SetOf::<Attribute<'a>>::decode_value(header, &mut inner)?;
        inner.finish()?;
        if set.is_empty() {
            return Err(Error::new(ErrorKind::ConstraintViolated, header.offset()));
        }
        Ok(SignedAttributes { set, header: header.raw(), contents: raw })
    }
}

impl EncodeValue for SignedAttributes<'_> {
    fn value_len(&self) -> Result<usize, Error> {
        Ok(self.contents.len())
    }

    fn encode_value(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        w.write_bytes(self.contents)
    }
}
