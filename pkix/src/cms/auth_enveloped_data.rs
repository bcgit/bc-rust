//! The authenticated-enveloped-data content type, RFC 5083: the decoded type, opening one,
//! and [`AuthEnvelopedDataBuilder`]. The recipients are those of enveloped-data.

use crate::asn1::{
    Any, Asn1, Encode, EncodeValue, Error, ErrorKind, FixedTag, Implicit, OctetString, SetOf,
    SetOfIter, SliceReader, Tag, Writer, encode_to_slice,
};
use crate::operator::{
    InputAeadDecryptor, InputAeadDecryptorProvider, KemKeyWrapper, KeyAgreeKeyWrapper, KeyWrapper,
    OutputAeadEncryptor, zeroized_on_error,
};
use crate::scratch::Scratch;

use crate::cms::create::{Attribute, AttributeSet};
use crate::cms::enveloped_data::OriginatorInfoOut;
use crate::cms::enveloped_data::RecipientIdentifier;
use crate::cms::enveloped_data::{
    ContentInfoOut, EncryptedContentInfo, EncryptedContentInfoOut, OriginatorInfo, RawSet,
    RecipientInfo, Recipients,
};
use crate::cms::error::CmsError;
use crate::cms::oid::{ID_CONTENT_TYPE, ID_CT_AUTH_ENVELOPED_DATA, ID_DATA};
use crate::cms::recipient::{Recipient, RecipientKeyUnwrapper, recipient_for, recipient_for_kek};
use crate::cms::signed_data::ORDER_KEPT;
use crate::cms::signed_data::{ContentInfo, SignedAttributes};
use crate::x509::{Certificate, CertificateList};

/// The longest authentication tag written.
const MAX_MAC_LEN: usize = 32;

impl<'a> ContentInfo<'a> {
    /// The content as authenticated-enveloped-data.
    ///
    /// # Errors
    /// [`CmsError::NotAuthEnvelopedData`] if `contentType` is not
    /// `id-ct-authEnvelopedData`, [`CmsError::Asn1`] if the content is not an
    /// `AuthEnvelopedData`.
    pub fn auth_enveloped_data(&self) -> Result<AuthEnvelopedData<'a>, CmsError> {
        if self.content_type != ID_CT_AUTH_ENVELOPED_DATA {
            return Err(CmsError::NotAuthEnvelopedData);
        }
        let mut reader =
            SliceReader::with_base(self.content.raw(), self.content.header().offset(), &ORDER_KEPT);
        let auth_enveloped_data = reader.read::<AuthEnvelopedData<'a>>()?;
        reader.finish()?;
        Ok(auth_enveloped_data)
    }
}

/// `AuthEnvelopedData ::= SEQUENCE { version CMSVersion, originatorInfo [0] IMPLICIT
/// OriginatorInfo OPTIONAL, recipientInfos RecipientInfos, authEncryptedContentInfo
/// EncryptedContentInfo, authAttrs [1] IMPLICIT AuthAttributes OPTIONAL, mac
/// MessageAuthenticationCode, unauthAttrs [2] IMPLICIT UnauthAttributes OPTIONAL }` (RFC 5083
/// Section 2.1). The version, which "MUST be set to 0", is not interpreted.
#[derive(Asn1, Clone, Debug)]
pub struct AuthEnvelopedData<'a> {
    /// The syntax version.
    pub version: u8,
    /// The originator's certificates and CRLs.
    #[asn1(implicit = 0)]
    pub originator_info: Option<OriginatorInfo<'a>>,
    /// The per-recipient information: "There MUST be at least one element".
    pub recipient_infos: SetOf<'a, RecipientInfo<'a>>,
    /// The authenticated and encrypted content.
    pub auth_encrypted_content_info: EncryptedContentInfo<'a>,
    /// The attributes that are authenticated and not encrypted: `AuthAttributes ::= SET
    /// SIZE (1..MAX) OF Attribute`, the type signed attributes have, kept with its content
    /// octets since they are the additional authenticated data.
    #[asn1(implicit = 1)]
    pub auth_attrs: Option<SignedAttributes<'a>>,
    /// The authentication tag.
    pub mac: OctetString<'a>,
    /// The attributes that are neither, each as encoded.
    #[asn1(implicit = 2)]
    pub unauth_attrs: Option<SetOf<'a, Any<'a>>>,
}

impl<'a> AuthEnvelopedData<'a> {
    /// The algorithm the content is encrypted and authenticated under, with its
    /// parameters.
    pub fn content_encryption_algorithm(&self) -> &crate::x509::AlgorithmIdentifier<'a> {
        &self.auth_encrypted_content_info.content_encryption_algorithm
    }

    /// The recipients, in order.
    pub fn recipients(&self) -> SetOfIter<'a, RecipientInfo<'a>> {
        self.recipient_infos.iter()
    }

    /// The entry for the recipient whose certificate `rid` names, whatever its kind.
    ///
    /// # Errors
    /// [`CmsError::NoRecipient`] if there is none, and [`CmsError::Asn1`] if an entry is
    /// malformed.
    pub fn recipient_for(&self, rid: &RecipientIdentifier<'_>) -> Result<Recipient<'a>, CmsError> {
        recipient_for(self.recipients(), rid)
    }

    /// The entry for the key-encryption key `key_identifier` names.
    ///
    /// # Errors
    /// [`CmsError::NoRecipient`] if there is none, and [`CmsError::Asn1`] if an entry is
    /// malformed.
    pub fn recipient_for_kek(&self, key_identifier: &[u8]) -> Result<Recipient<'a>, CmsError> {
        recipient_for_kek(self.recipients(), key_identifier)
    }

    /// Opens the envelope as `recipient`, found by [`recipient_for`](Self::recipient_for) or
    /// [`recipient_for_kek`](Self::recipient_for_kek): the content-authenticated-encryption
    /// key is recovered with `unwrapper`, which is of the entry's kind, a decryptor for
    /// the algorithm is taken from `provider`, and the content is written into the front
    /// of `out`, which must be at least as long as the encrypted content, once the tag over
    /// it and the authenticated attributes has verified. Attributes that are not DER are
    /// authenticated in their DER form, which is written after the content's place: `out`
    /// is then that much longer. Returns the content's length;
    /// `out` is zeroized on an error, so nothing unverified is released.
    ///
    /// # Errors
    /// Those of [`EnvelopedData::decrypt_out`](crate::cms::EnvelopedData::decrypt_out),
    /// [`CmsError::NoAuthenticatedAttributes`] when content that is not `id-data` comes
    /// without them, and [`CmsError::ContentTypeMismatch`] when they carry a content-type
    /// attribute that is not the content's type; a tag that does not verify is the
    /// decryptor's.
    pub fn decrypt_out<U, P, Kind>(
        &self,
        recipient: &Recipient<'_>,
        unwrapper: &U,
        provider: &P,
        out: &mut [u8],
    ) -> Result<usize, CmsError>
    where
        U: RecipientKeyUnwrapper<Kind>,
        P: InputAeadDecryptorProvider,
    {
        zeroized_on_error(out, |out| {
            let ciphertext = self.checked_ciphertext()?;
            unwrapper
                .content_key(recipient, |key| self.decrypt_with_key(provider, key, ciphertext, out))
        })
    }

    /// [`decrypt_out`](Self::decrypt_out) into a buffer sized here, returning the content.
    ///
    /// # Errors
    /// As [`decrypt_out`](Self::decrypt_out).
    #[cfg(feature = "alloc")]
    pub fn decrypt<U, P, Kind>(
        &self,
        recipient: &Recipient<'_>,
        unwrapper: &U,
        provider: &P,
    ) -> Result<alloc::vec::Vec<u8>, CmsError>
    where
        U: RecipientKeyUnwrapper<Kind>,
        P: InputAeadDecryptorProvider,
    {
        let room = self.auth_attrs.as_ref().map_or(0, aad_room);
        let mut out = alloc::vec![0u8; self.checked_ciphertext()?.len().saturating_add(room)];
        let len = self.decrypt_out(recipient, unwrapper, provider, &mut out)?;
        // What a block cipher wrote past the content, its padding, goes with the rest.
        out.get_mut(len..).unwrap_or_default().fill(0);
        out.truncate(len);
        Ok(out)
    }

    /// The encrypted content, once the authenticated attributes are what its type requires.
    fn checked_ciphertext(&self) -> Result<&'a [u8], CmsError> {
        let content = &self.auth_encrypted_content_info;
        match &self.auth_attrs {
            Some(attributes) => {
                let stated = attributes.get(&ID_CONTENT_TYPE)?.is_some();
                if stated && attributes.content_type()? != content.content_type {
                    return Err(CmsError::ContentTypeMismatch);
                }
            }
            // "The authAttrs MUST be present if the content type carried in
            // EncryptedContentInfo is not id-data."
            None if content.content_type != ID_DATA => {
                return Err(CmsError::NoAuthenticatedAttributes);
            }
            None => {}
        }
        Ok(content.encrypted_content.as_ref().ok_or(CmsError::NoEncryptedContent)?.as_bytes())
    }

    fn decrypt_with_key<P: InputAeadDecryptorProvider>(
        &self,
        provider: &P,
        key: &[u8],
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CmsError> {
        let algorithm = &self.auth_encrypted_content_info.content_encryption_algorithm;
        let decryptor = provider.get(algorithm, key)?;
        let mac = self.mac.as_bytes();
        let Some(attributes) = &self.auth_attrs else {
            // "If optional authenticated attributes are absent, then zero bits of input
            // are provided for the AAD".
            return Ok(decryptor.decrypt_out(&[], ciphertext, mac, out)?);
        };
        // RFC 5083 Section 2.2: the AAD is the attributes' DER encoding under "a universal
        // SET OF tag", not the `[1]` the message carries.
        if attributes.is_der_form() {
            let (header, header_len) = attributes.header_for_signature();
            let aad = [header.get(..header_len).unwrap_or(&[]), attributes.contents()];
            return Ok(decryptor.decrypt_out(&aad, ciphertext, mac, out)?);
        }
        // Read in another encoding, their DER form is written after the content's place.
        let required = ciphertext.len().saturating_add(aad_room(attributes));
        let (content, room) = out
            .split_at_mut_checked(ciphertext.len())
            .ok_or_else(|| Error::new(ErrorKind::InsufficientSize { required }, 0))?;
        let aad_len = attributes.der_for_signature(room)?;
        let over_der =
            decryptor.decrypt_out(&[room.get(..aad_len).unwrap_or(&[])], ciphertext, mac, content);
        room.fill(0);
        match over_der {
            Err(_) if provider.accepts_aad_as_read() => {
                // A sender that wrote another encoding and authenticated that.
                let decryptor = provider.get(algorithm, key)?;
                let aad = attributes.as_read_for_signature();
                Ok(decryptor.decrypt_out(&aad, ciphertext, mac, content)?)
            }
            result => Ok(result?),
        }
    }
}

/// The room the DER form of `attributes` takes past the content, when they were read in
/// another encoding.
fn aad_room(attributes: &SignedAttributes<'_>) -> usize {
    if attributes.is_der_form() {
        return 0;
    }
    let mut len = 0usize;
    // One that cannot be written is refused when it is.
    let _ = attributes.write_der_for_signature(&mut |piece| len = len.saturating_add(piece.len()));
    len
}

/// Builds an authenticated-enveloped-data message over `id-data` content: the recipients
/// are added as to an [`EnvelopedDataBuilder`](crate::cms::EnvelopedDataBuilder), and
/// [`finish_out`](Self::finish_out) encrypts and authenticates the content with the
/// [`OutputAeadEncryptor`] the key came from. `scratch` holds the recipients' encodings
/// and then the encrypted content.
///
/// `MAX_RECIPIENTS` bounds the recipients.
pub struct AuthEnvelopedDataBuilder<'s, const MAX_RECIPIENTS: usize = 8> {
    pub(in crate::cms) recipients: Recipients<'s, MAX_RECIPIENTS>,
    pub(in crate::cms) content_type_attribute: bool,
    pub(in crate::cms) originator: OriginatorInfoOut<'s>,
}

impl<'s> AuthEnvelopedDataBuilder<'s> {
    /// A builder for up to 8 recipients, with none yet and no authenticated attributes.
    pub fn new(scratch: &'s mut [u8]) -> Self {
        Self::new_bounded(scratch)
    }

    /// As [`new`](Self::new), into a `Vec` that is lengthened as the recipients and the
    /// encrypted content need: an empty one will do. What it held is overwritten.
    #[cfg(feature = "alloc")]
    pub fn new_vec_backed(scratch: &'s mut alloc::vec::Vec<u8>) -> Self {
        AuthEnvelopedDataBuilder {
            recipients: Recipients::new(Scratch::Growing(scratch)),
            content_type_attribute: false,
            originator: OriginatorInfoOut::NONE,
        }
    }
}

impl<'s, const MAX_RECIPIENTS: usize> AuthEnvelopedDataBuilder<'s, MAX_RECIPIENTS> {
    /// As [`new`](AuthEnvelopedDataBuilder::new), for up to `MAX_RECIPIENTS` recipients:
    /// `AuthEnvelopedDataBuilder::<2>::new_bounded(scratch)`.
    pub fn new_bounded(scratch: &'s mut [u8]) -> Self {
        AuthEnvelopedDataBuilder {
            recipients: Recipients::new(Scratch::Fixed(scratch)),
            content_type_attribute: false,
            originator: OriginatorInfoOut::NONE,
        }
    }

    /// The originator's certificates, for an `originatorInfo` (RFC 5083 Section 2.1),
    /// written in the order given.
    pub fn with_originator_certificates(mut self, certificates: &'s [Certificate<'s>]) -> Self {
        self.originator.certificates = certificates;
        self
    }

    /// CRLs for the `originatorInfo`, written in the order given.
    pub fn with_originator_crls(mut self, crls: &'s [CertificateList<'s>]) -> Self {
        self.originator.crls = crls;
        self
    }

    /// With the content-type attribute (RFC 5652 Section 11.1) as the authenticated
    /// attributes, so that the content's type is under the tag.
    pub fn with_content_type_attribute(mut self) -> Self {
        self.content_type_attribute = true;
        self
    }

    /// Adds a recipient that holds the key-encryption key `key_identifier` names (RFC 5652
    /// Section 6.2.3), with `wrapper` over that key and `encryptor` the one
    /// [`finish_out`](Self::finish_out) will be given.
    ///
    /// # Errors
    /// [`CmsError::Asn1`] with [`ErrorKind::CapacityExceeded`] past `MAX_RECIPIENTS` or
    /// [`ErrorKind::InsufficientSize`] when the scratch is full, and the wrapper's own.
    pub fn add_kek_recipient<W: KeyWrapper, E: OutputAeadEncryptor>(
        &mut self,
        key_identifier: &[u8],
        wrapper: &W,
        encryptor: &E,
    ) -> Result<(), CmsError> {
        self.recipients.add_kek(key_identifier, wrapper, encryptor.key())
    }

    /// Adds a recipient by its certificate (RFC 5652 Section 6.2.1), with `wrapper` over the
    /// certificate's public key.
    ///
    /// # Errors
    /// Those of [`add_kek_recipient`](Self::add_kek_recipient).
    pub fn add_key_trans_recipient<W: KeyWrapper, E: OutputAeadEncryptor>(
        &mut self,
        rid: &RecipientIdentifier<'_>,
        wrapper: &W,
        encryptor: &E,
    ) -> Result<(), CmsError> {
        self.recipients.add_key_trans(rid, wrapper, encryptor.key())
    }

    /// Adds a KEM recipient by its certificate (RFC 9629 Section 3), with `wrapper` over the
    /// certificate's KEM public key.
    ///
    /// # Errors
    /// Those of [`add_kek_recipient`](Self::add_kek_recipient).
    pub fn add_kem_recipient<W: KemKeyWrapper, E: OutputAeadEncryptor>(
        &mut self,
        rid: &RecipientIdentifier<'_>,
        wrapper: &W,
        encryptor: &E,
    ) -> Result<(), CmsError> {
        self.recipients.add_kem(rid, wrapper, encryptor.key())
    }

    /// Adds a key agreement recipient by its certificate (RFC 5652 Section 6.2.2), with
    /// `wrapper` holding the originator's key for the certificate's public key.
    ///
    /// # Errors
    /// Those of [`add_kek_recipient`](Self::add_kek_recipient).
    pub fn add_key_agree_recipient<W: KeyAgreeKeyWrapper, E: OutputAeadEncryptor>(
        &mut self,
        rid: &RecipientIdentifier<'_>,
        wrapper: &W,
        encryptor: &E,
    ) -> Result<(), CmsError> {
        self.recipients.add_key_agree(rid, wrapper, encryptor.key())
    }

    /// Encrypts and authenticates `content` with `encryptor` and writes the DER
    /// `ContentInfo` into the front of `out`, zeroized first and left so on every error,
    /// returning its length.
    ///
    /// # Errors
    /// [`CmsError::Asn1`] with [`ErrorKind::ConstraintViolated`] if there is no recipient
    /// ("There MUST be at least one element"), [`ErrorKind::InsufficientSize`] if the
    /// scratch or `out` is too small or the tag is longer than is written here, and the
    /// encryptor's own.
    pub fn finish_out<E: OutputAeadEncryptor>(
        self,
        content: &[u8],
        encryptor: E,
        out: &mut [u8],
    ) -> Result<usize, CmsError> {
        let attributes = [Attribute::ContentType(ID_DATA)];
        let auth_attrs = self.content_type_attribute.then_some(AttributeSet(&attributes));
        let originator = self.originator;
        zeroized_on_error(out, |out| {
            self.recipients.finish(encryptor.encrypted_len(content.len()), |recipients, free| {
                // The identifier borrows the encryptor, which encrypting consumes: its
                // encoding is taken first.
                let mut algorithm = [0u8; 64];
                let algorithm_len =
                    encode_to_slice(&encryptor.algorithm_identifier(), &mut algorithm)?.len();
                let too_small = |required| Error::new(ErrorKind::InsufficientSize { required }, 0);
                let required = encryptor.encrypted_len(content.len());
                let ciphertext = free.get_mut(..required).ok_or(too_small(required))?;
                let mut mac = [0u8; MAX_MAC_LEN];
                let mac_len = encryptor.mac_len();
                let mac = mac.get_mut(..mac_len).ok_or(too_small(mac_len))?;
                // The AAD is the attributes under their SET tag (RFC 5083 Section 2.2).
                let mut aad = [0u8; 32];
                let aad = match &auth_attrs {
                    Some(attributes) => encode_to_slice(attributes, &mut aad)?,
                    None => &[],
                };
                let written = encryptor.encrypt_out(&[aad], content, ciphertext, mac)?;
                let message = AuthEnvelopedDataOut {
                    originator,
                    recipients,
                    auth_encrypted_content_info: EncryptedContentInfoOut {
                        algorithm: algorithm.get(..algorithm_len).unwrap_or(&[]),
                        encrypted_content: OctetString::new(
                            ciphertext.get(..written).unwrap_or(&[]),
                        ),
                    },
                    auth_attrs,
                    mac: OctetString::new(mac),
                };
                let info = ContentInfoOut(ID_CT_AUTH_ENVELOPED_DATA, &message);
                Ok(encode_to_slice(&info, out)?.len())
            })
        })
    }

    /// Encrypts `content` with `encryptor` and returns the DER `ContentInfo`:
    /// [`finish_out`](Self::finish_out) into a buffer sized here. The scratch still holds
    /// the encrypted content on the way.
    ///
    /// # Errors
    /// As [`finish_out`](Self::finish_out), less `out`'s.
    #[cfg(feature = "alloc")]
    pub fn finish<E: OutputAeadEncryptor>(
        self,
        content: &[u8],
        encryptor: E,
    ) -> Result<alloc::vec::Vec<u8>, CmsError> {
        // The recipients as they are, the originator's certificates and CRLs, the content
        // encrypted, and the algorithm identifier, attributes, tag and headers around them.
        let capacity = self.recipients.used()
            + self.originator.field_len()?
            + encryptor.encrypted_len(content.len())
            + 256;
        crate::operator::written(capacity, |out| self.finish_out(content, encryptor, out))
    }
}

/// `AuthEnvelopedData` with recipients, content, authenticated attributes and tag,
/// encode-only.
struct AuthEnvelopedDataOut<'a> {
    originator: OriginatorInfoOut<'a>,
    recipients: RawSet<'a>,
    auth_encrypted_content_info: EncryptedContentInfoOut<'a>,
    auth_attrs: Option<AttributeSet<'a>>,
    mac: OctetString<'a>,
}

impl FixedTag for AuthEnvelopedDataOut<'_> {
    const TAG: Tag = Tag::SEQUENCE;
    const CONSTRUCTED: bool = true;
}

impl EncodeValue for AuthEnvelopedDataOut<'_> {
    fn value_len(&self) -> Result<usize, Error> {
        let auth_attrs = match &self.auth_attrs {
            Some(attributes) => Implicit::<1, _>::encoded_len_of(attributes)?,
            None => 0,
        };
        let parts = [
            // "It MUST be set to 0."
            0u8.encoded_len()?,
            self.originator.field_len()?,
            self.recipients.encoded_len()?,
            self.auth_encrypted_content_info.encoded_len()?,
            auth_attrs,
            self.mac.encoded_len()?,
        ];
        Ok(parts.iter().fold(0usize, |sum, len| sum.saturating_add(*len)))
    }

    fn encode_value(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        w.write(&0u8)?;
        self.originator.encode_field(w)?;
        w.write(&self.recipients)?;
        w.write(&self.auth_encrypted_content_info)?;
        if let Some(attributes) = &self.auth_attrs {
            Implicit::<1, _>::encode_of(attributes, w)?;
        }
        w.write(&self.mac)
    }
}
