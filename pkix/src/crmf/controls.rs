//! The controls, RFC 4211 Section 6, and the structures they carry.

use core::num::NonZeroU32;

use crate::asn1::codec::Identifier;
use crate::asn1::{
    Asn1, BitString, Config, ContentCodec, Decode, Encode, Error, ErrorKind, FixedTag, Int, OID,
    OctetString, Rules, SequenceOf, SequenceOfIter, SliceReader, Tag, UTF8String, ValueError,
    Writer, header_len,
};
use crate::cms::EnvelopedData;
use crate::pkcs::PrivateKeyInfo;
use crate::scratch::Scratch;
use crate::x509::{AlgorithmIdentifier, GeneralName, SubjectPublicKeyInfo};

use crate::crmf::error::CRMFError;
use crate::crmf::messages::AttributeTypeAndValue;
use crate::crmf::oid;

/// `Controls ::= SEQUENCE SIZE(1..MAX) OF AttributeTypeAndValue` (RFC 4211 Section 6).
///
/// Made with a [`ControlsBuilder`]; a control's value is read with one of the methods named
/// for it, or [`get`](Self::get) for a control defined elsewhere.
#[derive(Asn1, Clone, Debug)]
#[asn1(transparent, constraint = "SIZE (1..MAX)")]
pub struct Controls<'a>(pub SequenceOf<'a, AttributeTypeAndValue<'a>>);

impl<'a> Controls<'a> {
    /// The controls, in order.
    pub fn iter(&self) -> SequenceOfIter<'a, AttributeTypeAndValue<'a>> {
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

    /// The value of the control `id`, decoded as a `T`, if the control is there.
    ///
    /// # Errors
    /// [`CRMFError::ASN1`] if a control or the value does not decode, and
    /// [`CRMFError::RepeatedControl`] if `id` is there twice.
    pub fn get<T: Decode<'a>>(&self, id: &OID<'_>) -> Result<Option<T>, CRMFError> {
        let mut found = None;
        for control in self.0.iter() {
            let control = control?;
            if control.r#type != *id {
                continue;
            }
            if found.is_some() {
                return Err(CRMFError::RepeatedControl);
            }
            found = Some(control.value.decode_as::<T>(&Config::DER)?);
        }
        Ok(found)
    }

    /// The registration token (Section 6.1): "one-time information ... intended to be used
    /// by the CA to verify the identity of the subject prior to issuing a certificate".
    ///
    /// # Errors
    /// As [`get`](Self::get).
    pub fn reg_token(&self) -> Result<Option<UTF8String<'a>>, CRMFError> {
        self.get(&oid::ID_REG_CTRL_REG_TOKEN)
    }

    /// The authenticator (Section 6.2): "information used on an ongoing basis to establish a
    /// non-cryptographic check of identity in communication with the CA".
    ///
    /// # Errors
    /// As [`get`](Self::get).
    pub fn authenticator(&self) -> Result<Option<UTF8String<'a>>, CRMFError> {
        self.get(&oid::ID_REG_CTRL_AUTHENTICATOR)
    }

    /// The publication information (Section 6.3).
    ///
    /// # Errors
    /// As [`get`](Self::get).
    pub fn pki_publication_info(&self) -> Result<Option<PKIPublicationInfo<'a>>, CRMFError> {
        self.get(&oid::ID_REG_CTRL_PKI_PUBLICATION_INFO)
    }

    /// The archive options (Section 6.4).
    ///
    /// # Errors
    /// As [`get`](Self::get).
    pub fn pki_archive_options(&self) -> Result<Option<PKIArchiveOptions<'a>>, CRMFError> {
        self.get(&oid::ID_REG_CTRL_PKI_ARCHIVE_OPTIONS)
    }

    /// The certificate to be updated (Section 6.5).
    ///
    /// # Errors
    /// As [`get`](Self::get).
    pub fn old_cert_id(&self) -> Result<Option<CertId<'a>>, CRMFError> {
        self.get(&oid::ID_REG_CTRL_OLD_CERT_ID)
    }

    /// The key the CA is to encrypt its response to (Section 6.6).
    ///
    /// # Errors
    /// As [`get`](Self::get).
    pub fn protocol_encr_key(&self) -> Result<Option<SubjectPublicKeyInfo<'a>>, CRMFError> {
        self.get(&oid::ID_REG_CTRL_PROTOCOL_ENCR_KEY)
    }

    /// A public key algorithm "other than rsaEncryption" that the CA will certify, in the
    /// `keySpec` of a certificate request template (RFC 9810 Section 5.3.19.16).
    ///
    /// # Errors
    /// As [`get`](Self::get).
    pub fn alg_id(&self) -> Result<Option<AlgorithmIdentifier<'a>>, CRMFError> {
        self.get(&oid::ID_REG_CTRL_ALG_ID)
    }

    /// "The intended modulus bit length of the RSA key" in the `keySpec` of a certificate
    /// request template (RFC 9810 Section 5.3.19.16), an `INTEGER (1..MAX)`.
    ///
    /// # Errors
    /// As [`get`](Self::get), and [`CRMFError::ASN1`] for a length of zero.
    pub fn rsa_key_len(&self) -> Result<Option<NonZeroU32>, CRMFError> {
        match self.get::<u32>(&oid::ID_REG_CTRL_RSA_KEY_LEN)? {
            Some(bits) => Ok(Some(NonZeroU32::new(bits).ok_or(ValueError::IntegerOutOfRange)?)),
            None => Ok(None),
        }
    }
}

/// Builds a [`Controls`] into the caller's scratch space, one value at a time.
///
/// The first step that fails is reported by [`finish`](Self::finish), and the steps after it
/// do nothing.
///
/// ```
/// use bouncycastle_pkix::crmf::ControlsBuilder;
///
/// let mut scratch = [0u8; 64];
/// let controls = ControlsBuilder::new(&mut scratch).with_reg_token("one-time secret").finish()?;
/// assert_eq!(controls.reg_token()?.unwrap().as_str(), "one-time secret");
/// # Ok::<(), bouncycastle_pkix::crmf::CRMFError>(())
/// ```
#[derive(Debug)]
pub struct ControlsBuilder<'s>(AttributeValuesBuilder<'s>);

impl<'s> ControlsBuilder<'s> {
    /// No controls yet, to be encoded into `scratch`.
    pub fn new(scratch: &'s mut [u8]) -> Self {
        ControlsBuilder(AttributeValuesBuilder::new(Scratch::Fixed(scratch)))
    }

    /// No controls yet, to be encoded into `scratch`, which is lengthened as needed.
    #[cfg(feature = "alloc")]
    pub fn new_vec_backed(scratch: &'s mut alloc::vec::Vec<u8>) -> Self {
        ControlsBuilder(AttributeValuesBuilder::new(Scratch::Growing(scratch)))
    }

    /// Adds the control `id` with `value`.
    pub fn with_value<T: Encode>(mut self, id: OID<'_>, value: &T) -> Self {
        self.0.add(&id, value);
        self
    }

    /// Adds a registration token (Section 6.1).
    pub fn with_reg_token(self, token: &str) -> Self {
        self.with_value(oid::ID_REG_CTRL_REG_TOKEN, &UTF8String::new(token))
    }

    /// Adds an authenticator (Section 6.2).
    pub fn with_authenticator(self, authenticator: &str) -> Self {
        self.with_value(oid::ID_REG_CTRL_AUTHENTICATOR, &UTF8String::new(authenticator))
    }

    /// Adds publication information (Section 6.3).
    pub fn with_pki_publication_info(self, info: &PKIPublicationInfo<'_>) -> Self {
        self.with_value(oid::ID_REG_CTRL_PKI_PUBLICATION_INFO, info)
    }

    /// Adds archive options (Section 6.4).
    pub fn with_pki_archive_options(self, options: &PKIArchiveOptions<'_>) -> Self {
        self.with_value(oid::ID_REG_CTRL_PKI_ARCHIVE_OPTIONS, options)
    }

    /// Names the certificate to be updated (Section 6.5).
    pub fn with_old_cert_id(self, cert_id: &CertId<'_>) -> Self {
        self.with_value(oid::ID_REG_CTRL_OLD_CERT_ID, cert_id)
    }

    /// Gives the key the CA is to encrypt its response to (Section 6.6).
    pub fn with_protocol_encr_key(self, key: &SubjectPublicKeyInfo<'_>) -> Self {
        self.with_value(oid::ID_REG_CTRL_PROTOCOL_ENCR_KEY, key)
    }

    /// Names a public key algorithm in a certificate request template's `keySpec` (RFC 9810
    /// Section 5.3.19.16).
    pub fn with_alg_id(self, algorithm: &AlgorithmIdentifier<'_>) -> Self {
        self.with_value(oid::ID_REG_CTRL_ALG_ID, algorithm)
    }

    /// Gives an RSA modulus length in bits in a certificate request template's `keySpec`
    /// (RFC 9810 Section 5.3.19.16).
    pub fn with_rsa_key_len(self, bits: NonZeroU32) -> Self {
        self.with_value(oid::ID_REG_CTRL_RSA_KEY_LEN, &bits.get())
    }

    /// The values, borrowed from the scratch space.
    ///
    /// # Errors
    /// [`CRMFError::ASN1`]: the first step's that failed, with
    /// [`ErrorKind::InsufficientSize`] for a slice that is too small, and
    /// [`ErrorKind::ConstraintViolated`] if no value was added.
    pub fn finish(self) -> Result<Controls<'s>, CRMFError> {
        Ok(self.0.finish()?)
    }
}

/// What [`ControlsBuilder`] and [`RegInfoBuilder`](crate::crmf::RegInfoBuilder) are made of:
/// a `SEQUENCE SIZE(1..MAX) OF AttributeTypeAndValue` encoded into scratch space one value at
/// a time, the first failure kept.
#[derive(Debug)]
pub(in crate::crmf) struct AttributeValuesBuilder<'s> {
    scratch: Scratch<'s>,
    /// The octets of `scratch` written, the values from its start.
    len: usize,
    error: Option<Error>,
}

impl<'s> AttributeValuesBuilder<'s> {
    pub(in crate::crmf) fn new(scratch: Scratch<'s>) -> Self {
        AttributeValuesBuilder { scratch, len: 0, error: None }
    }

    /// Adds `value` under `id`, unless a step has failed.
    pub(in crate::crmf) fn add<T: Encode>(&mut self, id: &OID<'_>, value: &T) {
        if self.error.is_none() {
            match self.write(id, value) {
                Ok(written) => self.len += written,
                Err(e) => self.error = Some(e),
            }
        }
    }

    /// The values as a `V`, which is the sequence of them, borrowed from the scratch space.
    pub(in crate::crmf) fn finish<V: Decode<'s>>(self) -> Result<V, Error> {
        let AttributeValuesBuilder { mut scratch, len, error } = self;
        if let Some(error) = error {
            return Err(error);
        }
        // The values were written from the start: move them up to make room for the header.
        let header = header_len(Tag::SEQUENCE, true, len);
        scratch.reserve(len, header);
        let scratch = scratch.into_slice();
        let total = header.saturating_add(len);
        if total > scratch.len() {
            return Err(Error::new(ErrorKind::InsufficientSize { required: total }, 0));
        }
        scratch.copy_within(..len, header);
        Writer::new(&mut *scratch)
            .write_header(SEQUENCE, u64::try_from(len).unwrap_or(u64::MAX))?;
        let encoded: &'s [u8] = &*scratch;
        let mut reader = SliceReader::new(encoded.get(..total).unwrap_or(&[]), &Config::DER);
        let values = reader.read::<V>()?;
        reader.finish()?;
        Ok(values)
    }

    fn write<T: Encode>(&mut self, id: &OID<'_>, value: &T) -> Result<usize, Error> {
        let content_len = id.encoded_len()? + value.encoded_len()?;
        self.scratch.reserve(self.len, header_len(Tag::SEQUENCE, true, content_len) + content_len);
        let mut writer = Writer::new(self.scratch.get_mut(self.len..).unwrap_or(&mut []));
        writer.write_header(SEQUENCE, u64::try_from(content_len).unwrap_or(u64::MAX))?;
        writer.write(id)?;
        writer.write(value)?;
        Ok(writer.position())
    }
}

/// The header of a SEQUENCE.
const SEQUENCE: Identifier = Identifier { tag: Tag::SEQUENCE, constructed: true };

/// `PKIPublicationInfo ::= SEQUENCE { action INTEGER { dontPublish (0), pleasePublish (1) },
/// pubInfos SEQUENCE SIZE (1..MAX) OF SinglePubInfo OPTIONAL }` (RFC 4211 Section 6.3). "If
/// dontPublish is used, the pubInfos field MUST be omitted", and a value that breaks that
/// does not decode or encode.
#[derive(Asn1, Clone, Debug)]
#[asn1(validate = no_locations_when_not_published)]
#[allow(clippy::upper_case_acronyms)]
pub struct PKIPublicationInfo<'a> {
    /// "Whether or not the requestor wishes the CA/RA to publish the certificate."
    pub action: PublicationAction,
    /// "The locations where the requestor desires the CA/RA to publish the certificate."
    #[asn1(constraint = "SIZE (1..MAX)")]
    pub pub_infos: Option<SequenceOf<'a, SinglePubInfo<'a>>>,
}

fn no_locations_when_not_published(info: &PKIPublicationInfo<'_>) -> bool {
    info.action == PublicationAction::pleasePublish || info.pub_infos.is_none()
}

/// The `action` of a [`PKIPublicationInfo`]. Another value does not decode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(non_camel_case_types)]
pub enum PublicationAction {
    /// "The requester wishes the CA/RA not to publish the certificate."
    dontPublish = 0,
    /// "The requestor wishes the CA/RA to publish the certificate."
    pleasePublish = 1,
}

impl FixedTag for PublicationAction {
    const TAG: Tag = Tag::INTEGER;
    const CONSTRUCTED: bool = false;
}

impl<'a> ContentCodec<'a> for PublicationAction {
    fn decode_content(content: &'a [u8], rules: Rules) -> Result<Self, ValueError> {
        match u8::decode_content(content, rules)? {
            0 => Ok(PublicationAction::dontPublish),
            1 => Ok(PublicationAction::pleasePublish),
            _ => Err(ValueError::IntegerOutOfRange),
        }
    }

    fn content_len(&self) -> usize {
        1
    }

    fn encode_content(&self, out: &mut [u8]) -> Result<usize, Error> {
        (*self as u8).encode_content(out)
    }
}

/// `SinglePubInfo ::= SEQUENCE { pubMethod INTEGER { dontCare (0), x500 (1), web (2), ldap
/// (3) }, pubLocation GeneralName OPTIONAL }` (RFC 4211 Section 6.3).
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct SinglePubInfo<'a> {
    /// "The address type for the location at which the requestor desires the certificate to
    /// be placed".
    pub pub_method: PublicationMethod,
    /// "The address at which the certificate is to be placed."
    pub pub_location: Option<GeneralName<'a>>,
}

/// The `pubMethod` of a [`SinglePubInfo`]. Another value does not decode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(non_camel_case_types)]
pub enum PublicationMethod {
    /// "The CA/RA can publish the certificate in whatever locations it chooses."
    dontCare = 0,
    /// An X.500 directory.
    x500 = 1,
    /// The web.
    web = 2,
    /// An LDAP directory.
    ldap = 3,
}

impl FixedTag for PublicationMethod {
    const TAG: Tag = Tag::INTEGER;
    const CONSTRUCTED: bool = false;
}

impl<'a> ContentCodec<'a> for PublicationMethod {
    fn decode_content(content: &'a [u8], rules: Rules) -> Result<Self, ValueError> {
        match u8::decode_content(content, rules)? {
            0 => Ok(PublicationMethod::dontCare),
            1 => Ok(PublicationMethod::x500),
            2 => Ok(PublicationMethod::web),
            3 => Ok(PublicationMethod::ldap),
            _ => Err(ValueError::IntegerOutOfRange),
        }
    }

    fn content_len(&self) -> usize {
        1
    }

    fn encode_content(&self, out: &mut [u8]) -> Result<usize, Error> {
        (*self as u8).encode_content(out)
    }
}

/// `PKIArchiveOptions ::= CHOICE { encryptedPrivKey [0] EncryptedKey, keyGenParameters [1]
/// KeyGenParameters, archiveRemGenPrivKey [2] BOOLEAN }` (RFC 4211 Section 6.4).
// The encrypted key is the form that carries data; the others are a string and a flag.
#[allow(clippy::large_enum_variant)]
#[derive(Asn1, Clone, Debug)]
#[allow(clippy::upper_case_acronyms)]
pub enum PKIArchiveOptions<'a> {
    /// "An encrypted version of the private key."
    #[asn1(explicit = 0)]
    EncryptedPrivKey(EncryptedKey<'a>),
    /// `KeyGenParameters ::= OCTET STRING`: "the information needed by the requestor to
    /// regenerate the private key".
    #[asn1(implicit = 1)]
    KeyGenParameters(OctetString<'a>),
    /// "The requestor desires that the key generated by the CA/RA on the requestor's behalf
    /// be archived."
    #[asn1(implicit = 2)]
    ArchiveRemGenPrivKey(bool),
}

/// `EncryptedKey ::= CHOICE { encryptedValue EncryptedValue, envelopedData [0]
/// EnvelopedData }` (RFC 4211 Section 6.4).
#[derive(Asn1, Clone, Debug)]
pub enum EncryptedKey<'a> {
    /// The deprecated form, which is read and not interpreted.
    EncryptedValue(EncryptedValue<'a>),
    /// A CMS enveloped-data: "The encrypted private key MUST be placed in the envelopedData
    /// encryptedContentInfo encryptedContent OCTET STRING."
    #[asn1(implicit = 0)]
    EnvelopedData(EnvelopedData<'a>),
}

/// `EncryptedValue` (RFC 4211 Section 6.4), "deprecated in favor of the EnvelopedData
/// structure".
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct EncryptedValue<'a> {
    /// "The intended algorithm for which the value will be used".
    #[asn1(implicit = 0)]
    pub intended_alg: Option<AlgorithmIdentifier<'a>>,
    /// "The symmetric algorithm used to encrypt the value".
    #[asn1(implicit = 1)]
    pub symm_alg: Option<AlgorithmIdentifier<'a>>,
    /// "The (encrypted) symmetric key used to encrypt the value".
    #[asn1(implicit = 2)]
    pub enc_symm_key: Option<BitString<'a>>,
    /// "Algorithm used to encrypt the symmetric key".
    #[asn1(implicit = 3)]
    pub key_alg: Option<AlgorithmIdentifier<'a>>,
    /// "A brief description or identifier of the encValue content".
    #[asn1(implicit = 4)]
    pub value_hint: Option<OctetString<'a>>,
    /// "The encrypted value itself".
    pub enc_value: BitString<'a>,
}

/// `CertId ::= SEQUENCE { issuer GeneralName, serialNumber INTEGER }` (RFC 4211 Section
/// 6.5).
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct CertId<'a> {
    /// The certificate's issuer.
    pub issuer: GeneralName<'a>,
    /// Its serial number.
    pub serial_number: Int<'a>,
}

/// `EncKeyWithID ::= SEQUENCE { privateKey PrivateKeyInfo, identifier CHOICE { string
/// UTF8String, generalName GeneralName } OPTIONAL }` (RFC 4211 Section 4.2.1), the content
/// of type `id-ct-encKeyWithID` an encrypted private key is enveloped as.
#[derive(Asn1, Clone, Debug)]
pub struct EncKeyWithID<'a> {
    /// The private key.
    pub private_key: PrivateKeyInfo<'a>,
    /// Who the key is for, for a recovery agent to check a requester against.
    pub identifier: Option<EncKeyIdentifier<'a>>,
}

/// The `identifier` of an [`EncKeyWithID`].
#[derive(Asn1, Clone, Debug)]
pub enum EncKeyIdentifier<'a> {
    /// `string UTF8String`.
    String(UTF8String<'a>),
    /// `generalName GeneralName`.
    GeneralName(GeneralName<'a>),
}
