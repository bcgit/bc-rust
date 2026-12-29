//! The format's ASN.1 structures, as `org.bouncycastle.asn1.bc` of Bouncy Castle Java has
//! them.

use core::fmt;

use crate::asn1::{
    Any, Asn1, BitString, Config, Decode, Error, GeneralizedTime, OID, OctetString, SequenceOf,
    SliceReader, UTF8String,
};
use crate::pkcs::EncryptedPrivateKeyInfo;
use crate::x509::AlgorithmIdentifier;

/// `ObjectStore ::= SEQUENCE { CHOICE { encryptedObjectStoreData EncryptedObjectStoreData,
/// objectStoreData ObjectStoreData }, integrityCheck ObjectStoreIntegrityCheck }`: a key
/// store as it is in a file.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct ObjectStore<'a> {
    /// The store's data, as encoded: what the integrity check is over, and unverified.
    /// [`store_data`](Self::store_data) types it.
    pub store_data: Any<'a>,
    /// The MAC or the signature over [`store_data`](Self::store_data).
    pub integrity_check: ObjectStoreIntegrityCheck<'a>,
}

/// The data of an [`ObjectStore`], which is a choice between two SEQUENCEs with nothing
/// but their lengths to tell them apart: one of two elements is the encrypted form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoreData<'a> {
    /// The data encrypted under the store's password, which is what is written.
    Encrypted(EncryptedObjectStoreData<'a>),
    /// The data as it is, an [`ObjectStoreData`], which is the `store_data` of its
    /// [`ObjectStore`]. It is read, like the encrypted form, from a
    /// [`VerifiedObjectStore`](crate::bcfks::VerifiedObjectStore).
    Plain,
}

impl<'a> ObjectStore<'a> {
    /// Decodes an `ObjectStore`, the whole of `der`. Nothing is verified.
    ///
    /// # Errors
    /// What the DER rules refuse, and trailing bytes.
    pub fn from_der(der: &'a [u8]) -> Result<Self, Error> {
        let mut reader = SliceReader::new(der, &Config::DER);
        let store = reader.read::<Self>()?;
        reader.finish()?;
        // So that a store whose data is of neither form is refused here.
        store.store_data()?;
        Ok(store)
    }

    /// Which form the store's data has, by the number of its elements, with the encrypted
    /// form as it was read; nothing has verified it.
    ///
    /// # Errors
    /// What the DER rules refuse of either form.
    pub fn store_data(&self) -> Result<StoreData<'a>, Error> {
        let mut elements = self.store_data.contents_reader(&Config::DER);
        let mut count = 0usize;
        while !elements.is_empty() && count < 3 {
            elements.read::<Any<'a>>()?;
            count += 1;
        }
        Ok(if count == 2 {
            StoreData::Encrypted(self.store_data.decode_as(&Config::DER)?)
        } else {
            self.store_data.decode_as::<ObjectStoreData<'a>>(&Config::DER)?;
            StoreData::Plain
        })
    }
}

/// `EncryptedObjectStoreData ::= SEQUENCE { encryptionAlgorithm AlgorithmIdentifier,
/// encryptedContent OCTET STRING }`: an [`ObjectStoreData`] under PBES2.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct EncryptedObjectStoreData<'a> {
    /// `id-PBES2` with its parameters.
    pub encryption_algorithm: AlgorithmIdentifier<'a>,
    /// The encrypted [`ObjectStoreData`].
    pub encrypted_content: OctetString<'a>,
}

/// `ObjectStoreData ::= SEQUENCE { version INTEGER, integrityAlgorithm AlgorithmIdentifier,
/// creationDate GeneralizedTime, lastModifiedDate GeneralizedTime, objectDataSequence
/// ObjectDataSequence, comment UTF8String OPTIONAL }`, with `ObjectDataSequence ::= SEQUENCE
/// OF ObjectData`: what a store holds.
#[derive(Asn1, Clone, PartialEq, Eq)]
pub struct ObjectStoreData<'a> {
    /// 1.
    pub version: u32,
    /// The algorithm of the store's integrity check, which the check itself names again
    /// outside the encryption.
    pub integrity_algorithm: AlgorithmIdentifier<'a>,
    /// When the store was made.
    pub creation_date: GeneralizedTime,
    /// When it was last changed.
    pub last_modified_date: GeneralizedTime,
    /// The entries.
    pub object_data_sequence: SequenceOf<'a, ObjectData<'a>>,
    /// A comment.
    pub comment: Option<UTF8String<'a>>,
}

/// The `type` of an [`ObjectData`] that holds a certificate, as encoded.
pub const TYPE_CERTIFICATE: u32 = 0;
/// The `type` of one that holds a private key with its certificates, an
/// [`EncryptedPrivateKeyData`].
pub const TYPE_PRIVATE_KEY: u32 = 1;
/// The `type` of one that holds a secret key, an [`EncryptedSecretKeyData`].
pub const TYPE_SECRET_KEY: u32 = 2;
/// The `type` of one that holds a private key its writer was given already encrypted, an
/// [`EncryptedPrivateKeyData`].
pub const TYPE_PROTECTED_PRIVATE_KEY: u32 = 3;
/// The `type` of one that holds a secret key its writer was given already encrypted, an
/// [`EncryptedSecretKeyData`].
pub const TYPE_PROTECTED_SECRET_KEY: u32 = 4;
/// The `type` of one that holds a password-based key, an [`EncryptedSecretKeyData`] over a
/// [`PbkdKeyData`].
pub const TYPE_PBKDF_KEY: u32 = 5;

/// `ObjectData ::= SEQUENCE { type INTEGER, identifier UTF8String, creationDate
/// GeneralizedTime, lastModifiedDate GeneralizedTime, data OCTET STRING, comment UTF8String
/// OPTIONAL }`: one entry of a store.
#[derive(Asn1, Clone, PartialEq, Eq)]
pub struct ObjectData<'a> {
    /// What `data` holds: one of the `TYPE_` constants of this module.
    pub entry_type: u32,
    /// The entry's alias.
    pub identifier: UTF8String<'a>,
    /// When the entry was first made.
    pub creation_date: GeneralizedTime,
    /// When it was last set, which is what Bouncy Castle Java gives as a `KeyStore`'s
    /// creation date of the entry.
    pub last_modified_date: GeneralizedTime,
    /// The entry, in the form its type has.
    pub data: OctetString<'a>,
    /// A comment.
    pub comment: Option<UTF8String<'a>>,
}

/// `ObjectStoreIntegrityCheck ::= CHOICE { PbkdMacIntegrityCheck, [0] EXPLICIT
/// SignatureCheck }`.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub enum ObjectStoreIntegrityCheck<'a> {
    /// A MAC under a key derived from the store's password.
    Mac(PbkdMacIntegrityCheck<'a>),
    /// A signature.
    #[asn1(explicit = 0)]
    Signature(SignatureCheck<'a>),
}

/// `PbkdMacIntegrityCheck ::= SEQUENCE { macAlgorithm AlgorithmIdentifier, pbkdAlgorithm
/// KeyDerivationFunc, mac OCTET STRING }`.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct PbkdMacIntegrityCheck<'a> {
    /// The MAC's algorithm.
    pub mac_algorithm: AlgorithmIdentifier<'a>,
    /// How the MAC's key is derived from the password: `id-PBKDF2` or `id-scrypt`, with
    /// its parameters.
    pub pbkd_algorithm: AlgorithmIdentifier<'a>,
    /// The MAC.
    pub mac: OctetString<'a>,
}

/// `SignatureCheck ::= SEQUENCE { signatureAlgorithm AlgorithmIdentifier, certificates [0]
/// EXPLICIT Certificates OPTIONAL, signatureValue BIT STRING }`, with `Certificates ::=
/// SEQUENCE OF Certificate`.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct SignatureCheck<'a> {
    /// The signature's algorithm.
    pub signature_algorithm: AlgorithmIdentifier<'a>,
    /// The signer's certificate and those above it, each as encoded.
    #[asn1(explicit = 0)]
    pub certificates: Option<SequenceOf<'a, Any<'a>>>,
    /// The signature.
    pub signature_value: BitString<'a>,
}

/// `EncryptedPrivateKeyData ::= SEQUENCE { encryptedPrivateKeyInfo EncryptedPrivateKeyInfo,
/// certificates SEQUENCE OF Certificate }`: what a private key entry holds.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct EncryptedPrivateKeyData<'a> {
    /// The key, encrypted under the entry's password.
    pub encrypted_private_key_info: EncryptedPrivateKeyInfo<'a>,
    /// The key's certificate and those above it, each as encoded.
    pub certificates: SequenceOf<'a, Any<'a>>,
}

/// `EncryptedSecretKeyData ::= SEQUENCE { keyEncryptionAlgorithm AlgorithmIdentifier,
/// encryptedKeyData OCTET STRING }`: what a secret key entry holds, a [`SecretKeyData`]
/// under PBES2, and a PBE key entry, a [`PbkdKeyData`] likewise.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct EncryptedSecretKeyData<'a> {
    /// `id-PBES2` with its parameters.
    pub key_encryption_algorithm: AlgorithmIdentifier<'a>,
    /// The encrypted key.
    pub encrypted_key_data: OctetString<'a>,
}

/// `SecretKeyData ::= SEQUENCE { keyAlgorithm OBJECT IDENTIFIER, keyBytes OCTET STRING }`: a
/// secret key. There is no `PartialEq`, which would compare the key in variable time.
#[derive(Asn1, Clone)]
pub struct SecretKeyData<'a> {
    /// What the key is a key of.
    pub key_algorithm: OID<'a>,
    /// The key.
    pub key_bytes: OctetString<'a>,
}

/// `PbkdKeyData ::= SEQUENCE { keyAlgorithm UTF8String, password OCTET STRING, salt [0]
/// IMPLICIT OCTET STRING OPTIONAL, iterationCount [1] IMPLICIT INTEGER OPTIONAL, encoded [2]
/// IMPLICIT OCTET STRING OPTIONAL }`: a password-based key, as the password it was made of
/// and how. There is no `PartialEq`, which would compare them in variable time.
#[derive(Asn1, Clone)]
pub struct PbkdKeyData<'a> {
    /// The key's algorithm, as a Java `SecretKeyFactory` names it.
    pub key_algorithm: UTF8String<'a>,
    /// The password: each of its UTF-16 code units, high octet first.
    pub password: OctetString<'a>,
    /// The salt of the derivation.
    #[asn1(implicit = 0)]
    pub salt: Option<OctetString<'a>>,
    /// Its iteration count.
    #[asn1(implicit = 1)]
    pub iteration_count: Option<u32>,
    /// The derived key.
    #[asn1(implicit = 2)]
    pub encoded: Option<OctetString<'a>>,
}

// These hold, or may hold, a key: they print their shape and none of its content.

impl fmt::Debug for ObjectStoreData<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObjectStoreData")
            .field("version", &self.version)
            .field("integrity_algorithm", &self.integrity_algorithm.algorithm)
            .field("entries", &self.object_data_sequence.len())
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for ObjectData<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObjectData")
            .field("entry_type", &self.entry_type)
            .field("identifier", &self.identifier.as_str())
            .field("data_len", &self.data.as_bytes().len())
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for SecretKeyData<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretKeyData")
            .field("key_algorithm", &self.key_algorithm)
            .field("key_bytes_len", &self.key_bytes.as_bytes().len())
            .finish()
    }
}

impl fmt::Debug for PbkdKeyData<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PbkdKeyData")
            .field("key_algorithm", &self.key_algorithm.as_str())
            .finish_non_exhaustive()
    }
}

/// The whole of `ber` as a `T`.
pub(in crate::bcfks) fn read_all<'a, T: Decode<'a>>(
    ber: &'a [u8],
    config: &Config,
) -> Result<T, Error> {
    let mut reader = SliceReader::new(ber, config);
    let value = reader.read::<T>()?;
    reader.finish()?;
    Ok(value)
}
