//! The encrypted-data content type (RFC 5652 Section 8): content encrypted under a key the
//! message says nothing about, which the two sides hold by other means, such as a password.

use crate::asn1::codec::Identifier;
use crate::asn1::{Any, Asn1, Encode, Oid, SetOf, SliceReader, Tag, Writer, header_len};
use crate::operator::{PasswordDecryptor, PasswordEncryptor, zeroized_on_error};

use crate::cms::enveloped_data::EncryptedContentInfo;
use crate::cms::error::CmsError;
use crate::cms::oid::ID_ENCRYPTED_DATA;
use crate::cms::signed_data::{ContentInfo, ORDER_KEPT};

/// `EncryptedData ::= SEQUENCE { version CMSVersion, encryptedContentInfo
/// EncryptedContentInfo, unprotectedAttrs [1] IMPLICIT UnprotectedAttributes OPTIONAL }`
/// (RFC 5652 Section 8). The version is not interpreted.
#[derive(Asn1, Clone, Debug)]
pub struct EncryptedData<'a> {
    /// The syntax version.
    pub version: u8,
    /// The encrypted content.
    pub encrypted_content_info: EncryptedContentInfo<'a>,
    /// The attributes that are not encrypted, each as encoded.
    #[asn1(implicit = 1)]
    pub unprotected_attrs: Option<SetOf<'a, Any<'a>>>,
}

impl<'a> ContentInfo<'a> {
    /// The content as encrypted-data.
    ///
    /// # Errors
    /// [`CmsError::NotEncryptedData`] if `contentType` is not `id-encryptedData`,
    /// [`CmsError::Asn1`] if the content is not a DER `EncryptedData`.
    pub fn encrypted_data(&self) -> Result<EncryptedData<'a>, CmsError> {
        if self.content_type != ID_ENCRYPTED_DATA {
            return Err(CmsError::NotEncryptedData);
        }
        let mut reader =
            SliceReader::with_base(self.content.raw(), self.content.header().offset(), &ORDER_KEPT);
        let encrypted_data = reader.read::<EncryptedData<'a>>()?;
        reader.finish()?;
        Ok(encrypted_data)
    }
}

impl EncryptedData<'_> {
    /// Decrypts the content with `decryptor` into the front of `out`, which must be at
    /// least as long as the encrypted content, and returns the length of the content; `out`
    /// is zeroized first and left so on every error.
    ///
    /// # Errors
    /// [`CmsError::NoEncryptedContent`] if the content is not in the message, and those of
    /// [`PasswordDecryptor::decrypt_out`], as [`CmsError::X509`].
    pub fn decrypt_out(
        &self,
        decryptor: &impl PasswordDecryptor,
        out: &mut [u8],
    ) -> Result<usize, CmsError> {
        out.fill(0);
        let info = &self.encrypted_content_info;
        let content = info.encrypted_content.as_ref().ok_or(CmsError::NoEncryptedContent)?;
        Ok(decryptor.decrypt_out(&info.content_encryption_algorithm, content.as_bytes(), out)?)
    }

    /// Encrypts `content`, of type `content_type`, with `encryptor` and writes the DER
    /// `EncryptedData` into the front of `out`, zeroized first and left so on every error,
    /// returning its length. The version is 0 and there are no unprotected attributes.
    ///
    /// # Errors
    /// [`CmsError::Asn1`] if `out` is too small, and the encryptor's errors, as
    /// [`CmsError::X509`].
    pub fn encrypt_out<'s>(
        content_type: &Oid<'_>,
        content: &[u8],
        encryptor: impl PasswordEncryptor<'s>,
        out: &mut [u8],
    ) -> Result<usize, CmsError> {
        Ok(zeroized_on_error(out, |out| write(content_type, content, encryptor, out, false))?)
    }

    /// As [`encrypt_out`](Self::encrypt_out), writing the `ContentInfo` of type
    /// `id-encryptedData` that holds the `EncryptedData`.
    ///
    /// # Errors
    /// Those of [`encrypt_out`](Self::encrypt_out).
    pub fn encrypt_content_info_out<'s>(
        content_type: &Oid<'_>,
        content: &[u8],
        encryptor: impl PasswordEncryptor<'s>,
        out: &mut [u8],
    ) -> Result<usize, CmsError> {
        Ok(zeroized_on_error(out, |out| write(content_type, content, encryptor, out, true))?)
    }

    /// The length of what [`encrypt_out`](Self::encrypt_out) writes for `content_len`
    /// octets of content of type `content_type`, or with `in_content_info` what
    /// [`encrypt_content_info_out`](Self::encrypt_content_info_out) does.
    ///
    /// # Errors
    /// [`CmsError::Asn1`] if a value cannot be encoded.
    pub fn encrypted_len<'s>(
        content_type: &Oid<'_>,
        content_len: usize,
        encryptor: &impl PasswordEncryptor<'s>,
        in_content_info: bool,
    ) -> Result<usize, CmsError> {
        let lens = Lens::of(content_type, content_len, encryptor)?;
        Ok(if in_content_info { lens.content_info } else { lens.encrypted_data })
    }
}

/// `version` 0, encoded.
const VERSION_0_LEN: usize = 3;

/// The lengths of each layer of an `EncryptedData` being written.
struct Lens {
    ciphertext: usize,
    /// The content of `EncryptedContentInfo`.
    info_content: usize,
    /// The content of `EncryptedData`.
    data_content: usize,
    encrypted_data: usize,
    content_info: usize,
}

impl Lens {
    fn of<'s>(
        content_type: &Oid<'_>,
        content_len: usize,
        encryptor: &impl PasswordEncryptor<'s>,
    ) -> Result<Self, crate::PkixError> {
        let with_header =
            |tag, constructed, len: usize| header_len(tag, constructed, len).saturating_add(len);
        let ciphertext = encryptor.encrypted_len(content_len);
        let info_content = Encode::encoded_len(content_type)?
            .saturating_add(Encode::encoded_len(&encryptor.algorithm_identifier())?)
            .saturating_add(with_header(Tag::context(0), false, ciphertext));
        let data_content =
            VERSION_0_LEN.saturating_add(with_header(Tag::SEQUENCE, true, info_content));
        let encrypted_data = with_header(Tag::SEQUENCE, true, data_content);
        let content_info = with_header(
            Tag::SEQUENCE,
            true,
            Encode::encoded_len(&ID_ENCRYPTED_DATA)?.saturating_add(with_header(
                Tag::context(0),
                true,
                encrypted_data,
            )),
        );
        Ok(Lens { ciphertext, info_content, data_content, encrypted_data, content_info })
    }
}

fn write<'s>(
    content_type: &Oid<'_>,
    content: &[u8],
    encryptor: impl PasswordEncryptor<'s>,
    out: &mut [u8],
    in_content_info: bool,
) -> Result<usize, crate::PkixError> {
    let lens = Lens::of(content_type, content.len(), &encryptor)?;
    let sequence = Identifier { tag: Tag::SEQUENCE, constructed: true };
    let mut writer = Writer::new(&mut *out);
    if in_content_info {
        let explicit = header_len(Tag::context(0), true, lens.encrypted_data)
            .saturating_add(lens.encrypted_data);
        let inner = Encode::encoded_len(&ID_ENCRYPTED_DATA)?.saturating_add(explicit);
        writer.write_header(sequence, inner as u64)?;
        writer.write(&ID_ENCRYPTED_DATA)?;
        writer.write_header(
            Identifier { tag: Tag::context(0), constructed: true },
            lens.encrypted_data as u64,
        )?;
    }
    writer.write_header(sequence, lens.data_content as u64)?;
    writer.write(&0u8)?;
    writer.write_header(sequence, lens.info_content as u64)?;
    writer.write(content_type)?;
    writer.write(&encryptor.algorithm_identifier())?;
    writer.write_header(
        Identifier { tag: Tag::context(0), constructed: false },
        lens.ciphertext as u64,
    )?;
    let start = writer.position();
    let total = start.saturating_add(lens.ciphertext);
    let target = out.get_mut(start..total).ok_or_else(|| {
        crate::asn1::Error::new(crate::asn1::ErrorKind::InsufficientSize { required: total }, 0)
    })?;
    if encryptor.encrypt_out(content, target)? != lens.ciphertext {
        return Err(crate::PkixError::InvalidForCreation(
            "an encryptor that did not write the length it gave",
        ));
    }
    Ok(total)
}
