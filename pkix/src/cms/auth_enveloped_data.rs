//! The authenticated-enveloped-data content type, RFC 5083: the decoded type, opening one,
//! and [`AuthEnvelopedDataBuilder`]. The recipients are those of enveloped-data.

use bouncycastle_core::traits::RNG;

use crate::asn1::{
    Any, Asn1, Encode, EncodeValue, Error, ErrorKind, FixedTag, Implicit, OID, OctetString, SetOf,
    SetOfIter, SliceReader, Tag, Writer, encode_to_slice,
};
#[cfg(feature = "aes")]
use crate::operator::aes::AESInputDecryptorProvider;
#[cfg(feature = "pbe")]
use crate::operator::pbe::PasswordKeyWrapper;
use crate::operator::{
    InputAEADDecryptor, InputAEADDecryptorProvider, KEMKeyWrapper, KeyAgreeKeyWrapper, KeyWrapper,
    OutputAEADEncryptor, zeroized_on_error,
};
use crate::scratch::Scratch;

use crate::cms::create::{Attribute, AttributeSet};
use crate::cms::enveloped_data::OriginatorInfoOut;
use crate::cms::enveloped_data::RecipientIdentifier;
use crate::cms::enveloped_data::{
    ContentInfoOut, EncryptedContentInfo, EncryptedContentInfoOut, OriginatorInfo, RawSet,
    RecipientInfo, Recipients,
};
use crate::cms::error::CMSError;
use crate::cms::oid::{ID_CONTENT_TYPE, ID_CT_AUTH_ENVELOPED_DATA, ID_DATA};
use crate::cms::recipient::{
    Recipient, RecipientKeyUnwrapper, password_recipients, recipient_for, recipient_for_kek,
};
use crate::cms::signed_data::ORDER_KEPT;
use crate::cms::signed_data::{ContentInfo, SignedAttributes};
use crate::x509::{Certificate, CertificateList};

/// The longest authentication tag written.
const MAX_MAC_LEN: usize = 32;

impl<'a> ContentInfo<'a> {
    /// The content as authenticated-enveloped-data.
    ///
    /// # Errors
    /// [`CMSError::NotAuthEnvelopedData`] if `contentType` is not
    /// `id-ct-authEnvelopedData`, [`CMSError::ASN1`] if the content is not an
    /// `AuthEnvelopedData`.
    pub fn auth_enveloped_data(&self) -> Result<AuthEnvelopedData<'a>, CMSError> {
        if self.content_type != ID_CT_AUTH_ENVELOPED_DATA {
            return Err(CMSError::NotAuthEnvelopedData);
        }
        let mut reader =
            SliceReader::with_base(self.content.raw(), self.content.header().offset(), &ORDER_KEPT);
        let auth_enveloped_data = reader.read::<AuthEnvelopedData<'a>>()?;
        reader.finish()?;
        Ok(auth_enveloped_data)
    }
}

impl<'a> AuthEnvelopedData<'a> {
    /// Decodes an `AuthEnvelopedData` that is not in a `ContentInfo`, the whole of `ber`.
    /// `scratch` is as [`ContentInfo::from_ber`] has it.
    ///
    /// # Errors
    /// As [`ContentInfo::from_ber`].
    pub fn from_ber(ber: &'a [u8], scratch: &'a mut [u8]) -> Result<Self, CMSError> {
        use crate::asn1::Tag;
        use crate::asn1::codec::Identifier;
        use crate::cms::signed_data::{bare_encrypted_content, bare_from_ber};
        fn auth_attributes(path: &[Identifier]) -> bool {
            let sequence = Identifier { tag: Tag::SEQUENCE, constructed: true };
            let one = Identifier { tag: Tag::context(1), constructed: true };
            path == [sequence, one]
        }
        bare_from_ber(ber, scratch, &bare_encrypted_content, &auth_attributes)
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

    /// The password recipients, in order, as
    /// [`EnvelopedData::password_recipients`](crate::cms::EnvelopedData::password_recipients)
    /// has them.
    pub fn password_recipients(&self) -> impl Iterator<Item = Result<Recipient<'a>, CMSError>> {
        password_recipients(self.recipients())
    }

    /// The entry for the recipient whose certificate `rid` names, whatever its kind.
    ///
    /// # Errors
    /// [`CMSError::NoRecipient`] if there is none, and [`CMSError::ASN1`] if an entry is
    /// malformed.
    pub fn recipient_for(&self, rid: &RecipientIdentifier<'_>) -> Result<Recipient<'a>, CMSError> {
        recipient_for(self.recipients(), rid)
    }

    /// The entry for the key-encryption key `key_identifier` names.
    ///
    /// # Errors
    /// [`CMSError::NoRecipient`] if there is none, and [`CMSError::ASN1`] if an entry is
    /// malformed.
    pub fn recipient_for_kek(&self, key_identifier: &[u8]) -> Result<Recipient<'a>, CMSError> {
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
    /// Those of
    /// [`EnvelopedData::decrypt_with_out`](crate::cms::EnvelopedData::decrypt_with_out),
    /// [`CMSError::NoAuthenticatedAttributes`] when content that is not `id-data` comes
    /// without them, and [`CMSError::ContentTypeMismatch`] when they carry a content-type
    /// attribute that is not the content's type; a tag that does not verify is the
    /// decryptor's.
    pub fn decrypt_with_out<U, P, Kind>(
        &self,
        recipient: &Recipient<'_>,
        unwrapper: &U,
        provider: &P,
        out: &mut [u8],
    ) -> Result<usize, CMSError>
    where
        U: RecipientKeyUnwrapper<Kind>,
        P: InputAEADDecryptorProvider,
    {
        zeroized_on_error(out, |out| {
            let ciphertext = self.checked_ciphertext()?;
            let algorithm = &self.auth_encrypted_content_info.content_encryption_algorithm;
            unwrapper.content_key(
                recipient,
                |key| provider.get(algorithm, key).map(|_| ()),
                |key| self.decrypt_with_key(provider, key, ciphertext, out),
            )
        })
    }

    /// [`decrypt_with_out`](Self::decrypt_with_out) into a buffer sized here, returning the
    /// content.
    ///
    /// # Errors
    /// As [`decrypt_with_out`](Self::decrypt_with_out).
    #[cfg(feature = "alloc")]
    pub fn decrypt_with<U, P, Kind>(
        &self,
        recipient: &Recipient<'_>,
        unwrapper: &U,
        provider: &P,
    ) -> Result<alloc::vec::Vec<u8>, CMSError>
    where
        U: RecipientKeyUnwrapper<Kind>,
        P: InputAEADDecryptorProvider,
    {
        let room = self.auth_attrs.as_ref().map_or(0, aad_room);
        let mut out = alloc::vec![0u8; self.checked_ciphertext()?.len().saturating_add(room)];
        let len = self.decrypt_with_out(recipient, unwrapper, provider, &mut out)?;
        // What a block cipher wrote past the content, its padding, goes with the rest.
        out.get_mut(len..).unwrap_or_default().fill(0);
        out.truncate(len);
        Ok(out)
    }

    /// [`decrypt_with_out`](Self::decrypt_with_out) with the algorithms of
    /// [`AESInputDecryptorProvider::new`].
    ///
    /// # Errors
    /// As [`decrypt_with_out`](Self::decrypt_with_out).
    #[cfg(feature = "aes")]
    pub fn decrypt_out<U, Kind>(
        &self,
        recipient: &Recipient<'_>,
        unwrapper: &U,
        out: &mut [u8],
    ) -> Result<usize, CMSError>
    where
        U: RecipientKeyUnwrapper<Kind>,
    {
        self.decrypt_with_out(recipient, unwrapper, &AESInputDecryptorProvider::new(), out)
    }

    /// [`decrypt_with`](Self::decrypt_with) with the algorithms of
    /// [`AESInputDecryptorProvider::new`].
    ///
    /// # Errors
    /// As [`decrypt_with_out`](Self::decrypt_with_out).
    #[cfg(all(feature = "aes", feature = "alloc"))]
    pub fn decrypt<U, Kind>(
        &self,
        recipient: &Recipient<'_>,
        unwrapper: &U,
    ) -> Result<alloc::vec::Vec<u8>, CMSError>
    where
        U: RecipientKeyUnwrapper<Kind>,
    {
        self.decrypt_with(recipient, unwrapper, &AESInputDecryptorProvider::new())
    }

    /// The encrypted content, once the authenticated attributes are what its type requires.
    fn checked_ciphertext(&self) -> Result<&'a [u8], CMSError> {
        let content = &self.auth_encrypted_content_info;
        match &self.auth_attrs {
            Some(attributes) => {
                let stated = attributes.get(&ID_CONTENT_TYPE)?.is_some();
                if stated && attributes.content_type()? != content.content_type {
                    return Err(CMSError::ContentTypeMismatch);
                }
            }
            // "The authAttrs MUST be present if the content type carried in
            // EncryptedContentInfo is not id-data."
            None if content.content_type != ID_DATA => {
                return Err(CMSError::NoAuthenticatedAttributes);
            }
            None => {}
        }
        Ok(content.encrypted_content.as_ref().ok_or(CMSError::NoEncryptedContent)?.as_bytes())
    }

    fn decrypt_with_key<P: InputAEADDecryptorProvider>(
        &self,
        provider: &P,
        key: &[u8],
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CMSError> {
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
        let as_read = |out: &mut [u8]| {
            // A sender that wrote another encoding and authenticated that.
            let decryptor = provider.get(algorithm, key)?;
            let aad = attributes.as_read_for_signature();
            Ok(decryptor.decrypt_out(&aad, ciphertext, mac, out)?)
        };
        if attributes.is_der_form() {
            let (header, header_len) = attributes.header_for_signature();
            let aad = [header.get(..header_len).unwrap_or(&[]), attributes.contents()];
            return match decryptor.decrypt_out(&aad, ciphertext, mac, out) {
                // The length they were read under may still not be DER's.
                Err(_) if !attributes.is_der_as_read() && provider.accepts_aad_as_read() => {
                    as_read(out)
                }
                result => Ok(result?),
            };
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
            Err(_) if provider.accepts_aad_as_read() => as_read(content),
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

/// The longest authenticated attributes a builder writes: the content-type attribute over
/// a type of up to 45 content octets.
pub(in crate::cms) const MAX_AUTH_ATTRS_LEN: usize = 64;

/// Refuses authenticated attributes longer than [`MAX_AUTH_ATTRS_LEN`].
pub(in crate::cms) fn check_auth_attrs_len(attributes: &AttributeSet<'_>) -> Result<(), CMSError> {
    if attributes.encoded_len()? > MAX_AUTH_ATTRS_LEN {
        return Err(Error::new(ErrorKind::ConstraintViolated, 0).into());
    }
    Ok(())
}

/// Builds an authenticated-enveloped-data message: the recipients
/// are added as to an [`EnvelopedDataBuilder`](crate::cms::EnvelopedDataBuilder), and
/// [`finish_out`](Self::finish_out) encrypts and authenticates the content with the
/// [`OutputAEADEncryptor`] the builder was made with, whose key it is. `scratch` holds the
/// recipients' encodings and then the encrypted content.
///
/// `MAX_RECIPIENTS` bounds the recipients.
pub struct AuthEnvelopedDataBuilder<'s, E, const MAX_RECIPIENTS: usize = 8> {
    pub(in crate::cms) encryptor: E,
    pub(in crate::cms) recipients: Recipients<'s, MAX_RECIPIENTS>,
    pub(in crate::cms) content_type_attribute: bool,
    pub(in crate::cms) originator: OriginatorInfoOut<'s>,
    pub(in crate::cms) content_type: OID<'s>,
}

impl<'s, E: OutputAEADEncryptor> AuthEnvelopedDataBuilder<'s, E> {
    /// A builder for up to 8 recipients, with none yet and no authenticated attributes, of
    /// a message whose content `encryptor` encrypts.
    pub fn new(scratch: &'s mut [u8], encryptor: E) -> Self {
        Self::new_bounded(scratch, encryptor)
    }

    /// As [`new`](Self::new), into a `Vec` that is lengthened as the recipients and the
    /// encrypted content need: an empty one will do. What it held is overwritten.
    #[cfg(feature = "alloc")]
    pub fn new_vec_backed(scratch: &'s mut alloc::vec::Vec<u8>, encryptor: E) -> Self {
        AuthEnvelopedDataBuilder {
            encryptor,
            recipients: Recipients::new(Scratch::Growing(scratch)),
            content_type_attribute: false,
            originator: OriginatorInfoOut::NONE,
            content_type: ID_DATA,
        }
    }
}

impl<'s, E: OutputAEADEncryptor, const MAX_RECIPIENTS: usize>
    AuthEnvelopedDataBuilder<'s, E, MAX_RECIPIENTS>
{
    /// As [`new`](AuthEnvelopedDataBuilder::new), for up to `MAX_RECIPIENTS` recipients:
    /// `AuthEnvelopedDataBuilder::<_, 2>::new_bounded(scratch, encryptor)`.
    pub fn new_bounded(scratch: &'s mut [u8], encryptor: E) -> Self {
        AuthEnvelopedDataBuilder {
            encryptor,
            recipients: Recipients::new(Scratch::Fixed(scratch)),
            content_type_attribute: false,
            originator: OriginatorInfoOut::NONE,
            content_type: ID_DATA,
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

    /// Labels the content as `content_type` in place of `id-data`: the content given is
    /// then the octets of that type's value, for a CMS type the DER of the structure
    /// itself (a `SignedData`, not the `ContentInfo` around it).
    /// The content-type attribute is then written as the authenticated attributes, with
    /// that type: "The authAttrs MUST be present if the content type carried in
    /// EncryptedContentInfo is not id-data" (RFC 5083 Section 2.1).
    ///
    /// The type's object identifier may have at most 45 content octets: a longer one is
    /// refused when the message is written, as `ConstraintViolated`.
    pub fn with_content_type(mut self, content_type: OID<'s>) -> Self {
        self.content_type = content_type;
        self
    }

    /// With the content-type attribute (RFC 5652 Section 11.1) as the authenticated
    /// attributes, so that the content's type is under the tag: the choice for `id-data`
    /// content, any other type having it always.
    pub fn with_content_type_attribute(mut self) -> Self {
        self.content_type_attribute = true;
        self
    }

    /// Adds a recipient that holds the key-encryption key `key_identifier` names (RFC 5652
    /// Section 6.2.3), with `wrapper` over that key. As for every recipient, what the
    /// wrapper draws comes from `rng`, and a recipient that is refused is not added.
    ///
    /// # Errors
    /// [`CMSError::ASN1`] with [`ErrorKind::CapacityExceeded`] past `MAX_RECIPIENTS` or
    /// [`ErrorKind::InsufficientSize`] when the scratch is full, and the wrapper's own,
    /// a failure of `rng` among them.
    pub fn add_kek_recipient<W: KeyWrapper>(
        &mut self,
        key_identifier: &[u8],
        wrapper: &W,
        rng: &mut dyn RNG,
    ) -> Result<(), CMSError> {
        self.recipients.add_kek(key_identifier, wrapper, self.encryptor.key(), rng)
    }

    /// Adds a recipient by its certificate (RFC 5652 Section 6.2.1), with `wrapper` over the
    /// certificate's public key.
    ///
    /// # Errors
    /// Those of [`add_kek_recipient`](Self::add_kek_recipient).
    pub fn add_key_trans_recipient<W: KeyWrapper>(
        &mut self,
        rid: &RecipientIdentifier<'_>,
        wrapper: &W,
        rng: &mut dyn RNG,
    ) -> Result<(), CMSError> {
        self.recipients.add_key_trans(rid, wrapper, self.encryptor.key(), rng)
    }

    /// Adds a KEM recipient by its certificate (RFC 9629 Section 3), with `wrapper` over the
    /// certificate's KEM public key.
    ///
    /// # Errors
    /// Those of [`add_kek_recipient`](Self::add_kek_recipient).
    pub fn add_kem_recipient<W: KEMKeyWrapper>(
        &mut self,
        rid: &RecipientIdentifier<'_>,
        wrapper: &W,
        rng: &mut dyn RNG,
    ) -> Result<(), CMSError> {
        self.recipients.add_kem(rid, wrapper, self.encryptor.key(), rng)
    }

    /// Adds a key agreement recipient by its certificate (RFC 5652 Section 6.2.2), with
    /// `wrapper` over the certificate's public key and an originator's key generated here.
    ///
    /// # Errors
    /// Those of [`add_kek_recipient`](Self::add_kek_recipient).
    pub fn add_key_agree_recipient<W: KeyAgreeKeyWrapper>(
        &mut self,
        rid: &RecipientIdentifier<'_>,
        wrapper: &W,
        rng: &mut dyn RNG,
    ) -> Result<(), CMSError> {
        self.recipients.add_key_agree(rid, wrapper, self.encryptor.key(), rng)
    }

    /// Adds a recipient that holds a password (RFC 5652 Section 6.2.4), with `wrapper` made
    /// from the password.
    ///
    /// # Errors
    /// Those of [`add_kek_recipient`](Self::add_kek_recipient).
    #[cfg(feature = "pbe")]
    pub fn add_password_recipient<W: PasswordKeyWrapper>(
        &mut self,
        wrapper: &W,
        rng: &mut dyn RNG,
    ) -> Result<(), CMSError> {
        self.recipients.add_password(wrapper, self.encryptor.key(), rng)
    }

    /// Encrypts and authenticates `content` and writes the DER
    /// `ContentInfo` into the front of `out`, zeroized first and left so on every error,
    /// returning its length.
    ///
    /// # Errors
    /// [`CMSError::ASN1`] with [`ErrorKind::ConstraintViolated`] if there is no recipient
    /// ("There MUST be at least one element") or the content type is longer than
    /// [`with_content_type`](Self::with_content_type) allows, [`ErrorKind::InsufficientSize`]
    /// if the scratch or `out` is too small or the tag is longer than is written here, and
    /// the encryptor's own.
    pub fn finish_out(self, content: &[u8], out: &mut [u8]) -> Result<usize, CMSError> {
        let encryptor = self.encryptor;
        let content_type = self.content_type;
        let attributes = [Attribute::ContentType(content_type.clone())];
        let stated = self.content_type_attribute || content_type != ID_DATA;
        let auth_attrs = stated.then_some(AttributeSet(&attributes));
        let originator = self.originator;
        zeroized_on_error(out, |out| {
            if let Some(attributes) = &auth_attrs {
                check_auth_attrs_len(attributes)?;
            }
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
                let mut aad = [0u8; MAX_AUTH_ATTRS_LEN];
                let aad = match &auth_attrs {
                    Some(attributes) => encode_to_slice(attributes, &mut aad)?,
                    None => &[],
                };
                let written = encryptor.encrypt_out(&[aad], content, ciphertext, mac)?;
                let message = AuthEnvelopedDataOut {
                    originator,
                    recipients,
                    auth_encrypted_content_info: EncryptedContentInfoOut {
                        content_type: &content_type,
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

    /// Encrypts `content` and returns the DER `ContentInfo`:
    /// [`finish_out`](Self::finish_out) into a buffer sized here. The scratch still holds
    /// the encrypted content on the way.
    ///
    /// # Errors
    /// As [`finish_out`](Self::finish_out), less `out`'s.
    #[cfg(feature = "alloc")]
    pub fn finish(self, content: &[u8]) -> Result<alloc::vec::Vec<u8>, CMSError> {
        // The recipients as they are, the originator's certificates and CRLs, the content
        // encrypted, and the algorithm identifier, attributes, tag and headers around them.
        let capacity = self.recipients.used()
            + self.originator.field_len()?
            + self.encryptor.encrypted_len(content.len())
            + 2 * self.content_type.encoded_len()?
            + 256;
        crate::operator::written(capacity, |out| self.finish_out(content, out))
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
