//! `PrivateKeyInfo` and `EncryptedPrivateKeyInfo`, PKCS #8 as RFC 5958 Sections 2 and 3 give
//! them.

use core::fmt;

use crate::PKIXError;
use crate::asn1::codec::Identifier;
use crate::asn1::{
    Asn1, BitString, Config, Encode, OctetString, SetOf, SliceReader, Tag, Writer, encode_to_slice,
};
use crate::cms::Attribute;
use crate::operator::{PasswordDecryptor, PasswordEncryptor, zeroized_on_error};
use crate::pkcs::algorithms::PKCS8PrivateKey;
use crate::x509::AlgorithmIdentifier;

/// `OneAsymmetricKey ::= SEQUENCE { version Version, privateKeyAlgorithm
/// PrivateKeyAlgorithmIdentifier, privateKey PrivateKey, attributes [0] Attributes OPTIONAL,
/// ..., [[2: publicKey [1] PublicKey OPTIONAL ]], ... }`, with `PrivateKeyInfo ::=
/// OneAsymmetricKey` (RFC 5958 Section 2; the module's tags are IMPLICIT).
///
/// A value borrows the DER it was read from, private key included: the key is as exposed as
/// that buffer is, and clearing it is the caller's. `Debug` prints the algorithm and the
/// lengths, never the key, and there is no `PartialEq`, which would compare the key in
/// variable time.
///
/// Decoding and encoding hold the version to the fields: "If publicKey is present, then
/// version is set to v2 else version is set to v1". A `v2` value without a public key is
/// accepted, the text for it being "should".
#[derive(Asn1, Clone)]
#[asn1(validate = version_covers_fields)]
pub struct PrivateKeyInfo<'a> {
    /// `Version ::= INTEGER { v1(0), v2(1) }`.
    pub version: u8,
    /// The key's algorithm, with whatever parameters the algorithm gives a key pair.
    pub private_key_algorithm: AlgorithmIdentifier<'a>,
    /// The private key, in the encoding the algorithm defines.
    pub private_key: OctetString<'a>,
    /// `[0] Attributes`: information about the key. RFC 5958's module takes `Attribute` from
    /// the CMS module, so these are CMS attributes.
    #[asn1(implicit = 0)]
    pub attributes: Option<SetOf<'a, Attribute<'a>>>,
    /// `[1] PublicKey`: the public key, in the encoding the algorithm defines; `v2` only.
    #[asn1(implicit = 1)]
    pub public_key: Option<BitString<'a>>,
}

fn version_covers_fields(key: &PrivateKeyInfo<'_>) -> bool {
    key.version <= 1 && (key.public_key.is_none() || key.version == 1)
}

impl<'a> PrivateKeyInfo<'a> {
    /// A `v1` value: the algorithm and `private_key`, the key in the algorithm's encoding,
    /// with no attributes and no public key.
    pub const fn new(
        private_key_algorithm: AlgorithmIdentifier<'a>,
        private_key: &'a [u8],
    ) -> Self {
        PrivateKeyInfo {
            version: 0,
            private_key_algorithm,
            private_key: OctetString::new(private_key),
            attributes: None,
            public_key: None,
        }
    }

    /// With attributes, which a caller holding a slice of them makes with
    /// [`SetOf::from_slice`] after [`sort_der_set_of`](crate::asn1::sort_der_set_of).
    pub fn with_attributes(mut self, attributes: SetOf<'a, Attribute<'a>>) -> Self {
        self.attributes = Some(attributes);
        self
    }

    /// With the public key, which makes the value `v2`.
    pub fn with_public_key(mut self, public_key: BitString<'a>) -> Self {
        self.public_key = Some(public_key);
        self.version = 1;
        self
    }

    /// The private key, as a key type that is read from one.
    ///
    /// # Errors
    /// As [`PKCS8PrivateKey::from_private_key_info`].
    pub fn key<K: PKCS8PrivateKey>(&self) -> Result<K, PKIXError> {
        K::from_private_key_info(self)
    }

    /// Decodes a DER `PrivateKeyInfo`, the whole of `der`.
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] for anything the strict DER rules refuse, a version that does not
    /// cover the fields present, and trailing bytes.
    pub fn from_der(der: &'a [u8]) -> Result<Self, PKIXError> {
        Self::from_ber_with(der, &Config::DER)
    }

    /// As [`from_der`](Self::from_der) under the caller's ASN.1 configuration: RFC 5958
    /// Section 2 has generators use DER and says "receivers MUST support BER".
    ///
    /// # Errors
    /// Those of [`from_der`](Self::from_der), less what `config` allows.
    pub fn from_ber_with(der: &'a [u8], config: &Config) -> Result<Self, PKIXError> {
        let mut reader = SliceReader::new(der, config);
        let key = reader.read::<Self>()?;
        reader.finish()?;
        Ok(key)
    }

    /// The length of the DER encoding.
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if a value cannot be encoded.
    pub fn encoded_len(&self) -> Result<usize, PKIXError> {
        Ok(Encode::encoded_len(self)?)
    }

    /// Writes the DER encoding into the front of `out`, zeroized first and left so on an
    /// error, and returns its length.
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if `out` is shorter than [`encoded_len`](Self::encoded_len) or a
    /// value cannot be encoded.
    pub fn encode_out(&self, out: &mut [u8]) -> Result<usize, PKIXError> {
        out.fill(0);
        match encode_to_slice(self, out).map(<[u8]>::len) {
            Ok(len) => Ok(len),
            Err(e) => {
                out.fill(0);
                Err(e.into())
            }
        }
    }
}

impl PrivateKeyInfo<'_> {
    /// Encrypts the DER encoding with `encryptor` and writes the DER
    /// [`EncryptedPrivateKeyInfo`] into the front of `out`, zeroized first and left so on
    /// every error, returning its length. `out` is also the working space the plaintext
    /// encoding is laid out in before it is encrypted, so it must be longer than the
    /// result by [`encoded_len`](Self::encoded_len); that part is zeroized again before
    /// returning. [`encrypt_out_len`](Self::encrypt_out_len) is that length.
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if `out` is too small or a value cannot be encoded, and the
    /// encryptor's errors.
    pub fn encrypt_out<'s>(
        &self,
        encryptor: impl PasswordEncryptor<'s>,
        out: &mut [u8],
    ) -> Result<usize, PKIXError> {
        zeroized_on_error(out, |out| {
            let plain_len = Encode::encoded_len(self)?;
            let algorithm = encryptor.algorithm_identifier();
            let encrypted_len = encryptor.encrypted_len(plain_len);
            let octets = Identifier { tag: Tag::OCTET_STRING, constructed: false };
            let sequence = Identifier { tag: Tag::SEQUENCE, constructed: true };
            let (header_len, total) = {
                let mut writer = Writer::new(&mut *out);
                let octets_len = crate::asn1::header_len(Tag::OCTET_STRING, false, encrypted_len)
                    .saturating_add(encrypted_len);
                let content = Encode::encoded_len(&algorithm)?.saturating_add(octets_len);
                writer.write_header(sequence, content as u64)?;
                writer.write(&algorithm)?;
                writer.write_header(octets, encrypted_len as u64)?;
                (writer.position(), writer.position().saturating_add(encrypted_len))
            };
            let required = total.saturating_add(plain_len);
            let too_small = || {
                crate::asn1::Error::new(crate::asn1::ErrorKind::InsufficientSize { required }, 0)
            };
            let (front, work) = out.split_at_mut_checked(total).ok_or_else(too_small)?;
            let plain = work.get_mut(..plain_len).ok_or_else(too_small)?;
            encode_to_slice(self, &mut *plain)?;
            let target = front.get_mut(header_len..).unwrap_or_default();
            let result = encryptor.encrypt_out(plain, target);
            plain.fill(0);
            if result? != encrypted_len {
                return Err(PKIXError::InvalidForCreation(
                    "an encryptor that did not write the length it gave",
                ));
            }
            Ok(total)
        })
    }

    /// The length of `out` that [`encrypt_out`](Self::encrypt_out) needs under `encryptor`:
    /// what it writes and the working space beside it.
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] if a value cannot be encoded.
    pub fn encrypt_out_len<'s>(
        &self,
        encryptor: &impl PasswordEncryptor<'s>,
    ) -> Result<usize, PKIXError> {
        let plain_len = Encode::encoded_len(self)?;
        let encrypted_len = encryptor.encrypted_len(plain_len);
        let octets_len = crate::asn1::header_len(Tag::OCTET_STRING, false, encrypted_len)
            .saturating_add(encrypted_len);
        let content =
            Encode::encoded_len(&encryptor.algorithm_identifier())?.saturating_add(octets_len);
        Ok(crate::asn1::header_len(Tag::SEQUENCE, true, content)
            .saturating_add(content)
            .saturating_add(plain_len))
    }

    /// As [`encrypt_out`](Self::encrypt_out), into a buffer sized here: the DER
    /// [`EncryptedPrivateKeyInfo`].
    ///
    /// # Errors
    /// As [`encrypt_out`](Self::encrypt_out), less the buffer's.
    #[cfg(feature = "alloc")]
    pub fn encrypt<'s>(
        &self,
        encryptor: impl PasswordEncryptor<'s>,
    ) -> Result<alloc::vec::Vec<u8>, PKIXError> {
        let capacity = self.encrypt_out_len(&encryptor)?;
        crate::operator::written(capacity, |out| self.encrypt_out(encryptor, out))
    }
}

impl fmt::Debug for PrivateKeyInfo<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateKeyInfo")
            .field("version", &self.version)
            .field("private_key_algorithm", &self.private_key_algorithm)
            .field("private_key_len", &self.private_key.as_bytes().len())
            .field("has_attributes", &self.attributes.is_some())
            .field("has_public_key", &self.public_key.is_some())
            .finish()
    }
}

/// `EncryptedPrivateKeyInfo ::= SEQUENCE { encryptionAlgorithm
/// EncryptionAlgorithmIdentifier, encryptedData EncryptedData }`, with `EncryptedData ::=
/// OCTET STRING`, the encryption of a [`PrivateKeyInfo`] (RFC 5958 Section 3). One is made
/// with [`PrivateKeyInfo::encrypt_out`].
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct EncryptedPrivateKeyInfo<'a> {
    /// It "identifies the algorithm under which the private-key information is encrypted".
    pub encryption_algorithm: AlgorithmIdentifier<'a>,
    /// "The result of encrypting the private-key information (i.e., the PrivateKeyInfo)".
    pub encrypted_data: OctetString<'a>,
}

impl<'a> EncryptedPrivateKeyInfo<'a> {
    /// Decodes a DER `EncryptedPrivateKeyInfo`, the whole of `der`.
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] for anything the strict DER rules refuse, and trailing bytes.
    pub fn from_der(der: &'a [u8]) -> Result<Self, PKIXError> {
        Self::from_ber_with(der, &Config::DER)
    }

    /// As [`from_der`](Self::from_der) under the caller's ASN.1 configuration, as
    /// [`PrivateKeyInfo::from_ber_with`] is for the key in the clear. The encrypted data
    /// must still be one string.
    ///
    /// # Errors
    /// Those of [`from_der`](Self::from_der), less what `config` allows.
    pub fn from_ber_with(ber: &'a [u8], config: &Config) -> Result<Self, PKIXError> {
        let mut reader = SliceReader::new(ber, config);
        let key = reader.read::<Self>()?;
        reader.finish()?;
        Ok(key)
    }

    /// Decrypts with `decryptor` into the front of `out`, which must be at least as long
    /// as the encrypted data, and returns the length of what [`PrivateKeyInfo::from_der`]
    /// then reads there; `out` is zeroized first and left so on every error. What is
    /// written is the private key: clearing `out` after use is the caller's.
    ///
    /// # Errors
    /// Those of [`PasswordDecryptor::decrypt_out`]. A wrong password that happens to
    /// leave valid padding is not an error here, and shows as a `PrivateKeyInfo` that does
    /// not decode.
    pub fn decrypt_out(
        &self,
        decryptor: &impl PasswordDecryptor,
        out: &mut [u8],
    ) -> Result<usize, PKIXError> {
        decryptor.decrypt_out(&self.encryption_algorithm, self.encrypted_data.as_bytes(), out)
    }
}
