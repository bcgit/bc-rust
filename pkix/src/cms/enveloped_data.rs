//! The enveloped-data content type, RFC 5652 Section 6: the decoded types, opening an
//! envelope, and [`EnvelopedDataBuilder`].

#[cfg(feature = "pbe")]
use core::cell::Cell;

#[cfg(feature = "pbe")]
use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_core::traits::RNG;

#[cfg(feature = "pbe")]
use crate::PKIXError;
use crate::asn1::{
    Any, Asn1, BitString, Config, Encode, EncodeValue, Error, ErrorKind, Explicit, FixedTag,
    GeneralizedTime, Implicit, OID, OctetString, SequenceOf, SetOf, SetOfIter, SliceReader, Tag,
    Writer, encode_to_slice,
};
#[cfg(feature = "aes")]
use crate::operator::aes::AESInputDecryptorProvider;
#[cfg(feature = "pbe")]
use crate::operator::pbe::{KEY_ENCRYPTION_PARAMETERS_LEN, PBKDF2KeyUnwrapper, PasswordKeyWrapper};
use crate::operator::{
    InputDecryptor, InputDecryptorProvider, KEMEncryptedKey, KEMKeyUnwrapper, KEMKeyWrapper,
    KeyAgreeEncryptedKey, KeyAgreeKeyUnwrapper, KeyAgreeKeyWrapper, KeyUnwrapper, KeyWrapper,
    OutputEncryptor, check_key, zeroized_on_error,
};
use crate::scratch::Scratch;
use crate::x509::{AlgorithmIdentifier, Certificate, CertificateList};

use crate::cms::error::CMSError;
use crate::cms::oid::{ID_DATA, ID_ENVELOPED_DATA, ID_ORI_KEM};
use crate::cms::recipient::{
    Recipient, RecipientKeyUnwrapper, password_recipients, recipient_for, recipient_for_kek,
};
use crate::cms::signed_data::ORDER_KEPT;
use crate::cms::signed_data::{
    CertificateChoices, ContentInfo, IssuerAndSerialNumber, RevocationInfoChoice, SignerIdentifier,
};

/// The longest content-encryption key an envelope is opened with here.
const MAX_KEY_LEN: usize = 64;

/// The longest encrypted key: an RSA-8192 key transport.
const MAX_WRAPPED_LEN: usize = 1024;

/// The longest KEM ciphertext a recipient is added with: ML-KEM-1024's is 1568 octets.
const MAX_KEM_CT_LEN: usize = 2048;

/// The longest originator public key a key agreement recipient is added with: an
/// uncompressed P-521 point.
const MAX_ORIGINATOR_KEY_LEN: usize = 133;

impl<'a> ContentInfo<'a> {
    /// The content as enveloped-data.
    ///
    /// # Errors
    /// [`CMSError::NotEnvelopedData`] if `contentType` is not `id-envelopedData`,
    /// [`CMSError::ASN1`] if the content is not an `EnvelopedData`.
    pub fn enveloped_data(&self) -> Result<EnvelopedData<'a>, CMSError> {
        if self.content_type != ID_ENVELOPED_DATA {
            return Err(CMSError::NotEnvelopedData);
        }
        let mut reader =
            SliceReader::with_base(self.content.raw(), self.content.header().offset(), &ORDER_KEPT);
        let enveloped_data = reader.read::<EnvelopedData<'a>>()?;
        reader.finish()?;
        Ok(enveloped_data)
    }
}

impl<'a> EnvelopedData<'a> {
    /// Decodes an `EnvelopedData` that is not in a `ContentInfo`, the whole of `ber`.
    /// `scratch` is as [`ContentInfo::from_ber`] has it.
    ///
    /// # Errors
    /// As [`ContentInfo::from_ber`].
    pub fn from_ber(ber: &'a [u8], scratch: &'a mut [u8]) -> Result<Self, CMSError> {
        use crate::cms::signed_data::{bare_encrypted_content, bare_from_ber};
        bare_from_ber(ber, scratch, &bare_encrypted_content, crate::asn1::NO_VALUES_AS_READ)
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

/// `EnvelopedData ::= SEQUENCE { version CMSVersion, originatorInfo [0] IMPLICIT
/// OriginatorInfo OPTIONAL, recipientInfos RecipientInfos, encryptedContentInfo
/// EncryptedContentInfo, unprotectedAttrs [1] IMPLICIT UnprotectedAttributes OPTIONAL }` (RFC
/// 5652 Section 6.1). The version is not interpreted.
#[derive(Asn1, Clone, Debug)]
pub struct EnvelopedData<'a> {
    /// The syntax version.
    pub version: u8,
    /// The originator's certificates and CRLs.
    #[asn1(implicit = 0)]
    pub originator_info: Option<OriginatorInfo<'a>>,
    /// The per-recipient information: "There MUST be at least one element".
    pub recipient_infos: SetOf<'a, RecipientInfo<'a>>,
    /// The encrypted content.
    pub encrypted_content_info: EncryptedContentInfo<'a>,
    /// The attributes that are not encrypted, each as encoded.
    #[asn1(implicit = 1)]
    pub unprotected_attrs: Option<SetOf<'a, Any<'a>>>,
}

/// `OriginatorInfo ::= SEQUENCE { certs [0] IMPLICIT CertificateSet OPTIONAL, crls [1]
/// IMPLICIT RevocationInfoChoices OPTIONAL }` (RFC 5652 Section 6.1).
#[derive(Asn1, Clone, Debug)]
pub struct OriginatorInfo<'a> {
    /// The originator's certificates, in the order the message has them, which need not
    /// be DER's.
    #[asn1(implicit = 0, tolerate(unsorted_set_of))]
    pub certs: Option<SetOf<'a, CertificateChoices<'a>>>,
    /// The CRLs, likewise.
    #[asn1(implicit = 1, tolerate(unsorted_set_of))]
    pub crls: Option<SetOf<'a, RevocationInfoChoice<'a>>>,
}

impl<'a> OriginatorInfo<'a> {
    /// The X.509 certificates of `certs`, in order, skipping the other certificate forms.
    pub fn certificates(&self) -> impl Iterator<Item = Result<Certificate<'a>, CMSError>> + '_ {
        self.certs.iter().flat_map(|set| set.iter()).filter_map(|choice| match choice {
            Ok(CertificateChoices::Certificate(cert)) => Some(Ok(cert)),
            Ok(CertificateChoices::Unknown(_)) => None,
            Err(e) => Some(Err(e.into())),
        })
    }

    /// The CRLs of `crls`, in order, skipping the other revocation formats.
    pub fn crls(&self) -> impl Iterator<Item = Result<CertificateList<'a>, CMSError>> + '_ {
        self.crls.iter().flat_map(|set| set.iter()).filter_map(|choice| match choice {
            Ok(RevocationInfoChoice::CRL(crl)) => Some(Ok(crl)),
            Ok(RevocationInfoChoice::Unknown(_)) => None,
            Err(e) => Some(Err(e.into())),
        })
    }
}

/// `EncryptedContentInfo ::= SEQUENCE { contentType ContentType, contentEncryptionAlgorithm
/// ContentEncryptionAlgorithmIdentifier, encryptedContent [0] IMPLICIT EncryptedContent
/// OPTIONAL }` (RFC 5652 Section 6.1).
#[derive(Asn1, Clone, Debug)]
pub struct EncryptedContentInfo<'a> {
    /// The type of the content that was encrypted.
    pub content_type: OID<'a>,
    /// The content-encryption algorithm, with its parameters.
    pub content_encryption_algorithm: AlgorithmIdentifier<'a>,
    /// The encrypted content; absent when it is supplied by other means.
    #[asn1(implicit = 0)]
    pub encrypted_content: Option<OctetString<'a>>,
}

/// `RecipientInfo ::= CHOICE { ktri KeyTransRecipientInfo, kari [1] KeyAgreeRecipientInfo,
/// kekri [2] KEKRecipientInfo, pwri [3] PasswordRecipientinfo, ori [4] OtherRecipientInfo }`
/// (RFC 5652 Section 6.2). The other recipient is typed as far as its type and value, and
/// an alternative that is none of the five is kept as encoded, since "all implementations
/// MUST gracefully handle unimplemented alternatives".
#[derive(Asn1, Clone, Debug)]
#[asn1(extensible)]
pub enum RecipientInfo<'a> {
    /// `ktri`: the key encrypted under the recipient's public key.
    KeyTrans(KeyTransRecipientInfo<'a>),
    /// `kekri`: the key encrypted under a previously distributed key-encryption key.
    #[asn1(implicit = 2)]
    KEK(KEKRecipientInfo<'a>),
    /// `kari [1] KeyAgreeRecipientInfo`: the key under a pairwise key the originator and
    /// the recipient agree on.
    #[asn1(implicit = 1)]
    KeyAgree(KeyAgreeRecipientInfo<'a>),
    /// `pwri`: the key encrypted under a key-encryption key derived from a password.
    #[asn1(implicit = 3)]
    Password(PasswordRecipientInfo<'a>),
    /// `ori`: a key management technique named by an object identifier, of which
    /// [`kem`](Self::kem) reads the KEM recipient.
    #[asn1(implicit = 4)]
    Other(OtherRecipientInfo<'a>),
    /// Any other alternative, with its tag.
    Unknown(Any<'a>),
}

/// `RecipientIdentifier ::= CHOICE { issuerAndSerialNumber IssuerAndSerialNumber,
/// subjectKeyIdentifier [0] SubjectKeyIdentifier }` (RFC 5652 Section 6.2.1): the two forms
/// of a [`SignerIdentifier`], naming a recipient's certificate.
pub type RecipientIdentifier<'a> = SignerIdentifier<'a>;

/// `KeyTransRecipientInfo ::= SEQUENCE { version CMSVersion, rid RecipientIdentifier,
/// keyEncryptionAlgorithm KeyEncryptionAlgorithmIdentifier, encryptedKey EncryptedKey }` (RFC
/// 5652 Section 6.2.1), `RecipientIdentifier` having the two forms of a signer identifier.
#[derive(Asn1, Clone, Debug)]
pub struct KeyTransRecipientInfo<'a> {
    /// `0` with `issuerAndSerialNumber`, `2` with `subjectKeyIdentifier`.
    pub version: u8,
    /// The recipient's certificate.
    pub rid: RecipientIdentifier<'a>,
    /// The key-encryption algorithm.
    pub key_encryption_algorithm: AlgorithmIdentifier<'a>,
    /// The encrypted content-encryption key.
    pub encrypted_key: OctetString<'a>,
}

/// `KEKRecipientInfo ::= SEQUENCE { version CMSVersion, kekid KEKIdentifier,
/// keyEncryptionAlgorithm KeyEncryptionAlgorithmIdentifier, encryptedKey EncryptedKey }` (RFC
/// 5652 Section 6.2.3).
#[derive(Asn1, Clone, Debug)]
#[allow(clippy::upper_case_acronyms)]
pub struct KEKRecipientInfo<'a> {
    /// "It MUST always be 4."
    pub version: u8,
    /// Which key-encryption key.
    pub kekid: KEKIdentifier<'a>,
    /// The key-encryption algorithm.
    pub key_encryption_algorithm: AlgorithmIdentifier<'a>,
    /// The encrypted content-encryption key.
    pub encrypted_key: OctetString<'a>,
}

/// `PasswordRecipientInfo ::= SEQUENCE { version CMSVersion, keyDerivationAlgorithm [0]
/// KeyDerivationAlgorithmIdentifier OPTIONAL, keyEncryptionAlgorithm
/// KeyEncryptionAlgorithmIdentifier, encryptedKey EncryptedKey }` (RFC 5652 Section 6.2.4).
#[derive(Asn1, Clone, Debug)]
pub struct PasswordRecipientInfo<'a> {
    /// "It MUST always be 0."
    pub version: u8,
    /// How the key-encryption key is derived from the password. "If this field is absent,
    /// the key-encryption key is supplied from an external source".
    #[asn1(implicit = 0)]
    pub key_derivation_algorithm: Option<AlgorithmIdentifier<'a>>,
    /// The key-encryption algorithm.
    pub key_encryption_algorithm: AlgorithmIdentifier<'a>,
    /// The encrypted content-encryption key.
    pub encrypted_key: OctetString<'a>,
}

/// `KEKIdentifier ::= SEQUENCE { keyIdentifier OCTET STRING, date GeneralizedTime OPTIONAL,
/// other OtherKeyAttribute OPTIONAL }` (RFC 5652 Section 6.2.3).
#[derive(Asn1, Clone, Debug)]
#[allow(clippy::upper_case_acronyms)]
pub struct KEKIdentifier<'a> {
    /// The key-encryption key's identifier.
    pub key_identifier: OctetString<'a>,
    /// One key of a set distributed together.
    pub date: Option<GeneralizedTime>,
    /// `OtherKeyAttribute`, as encoded.
    pub other: Option<Any<'a>>,
}

/// `KeyAgreeRecipientInfo ::= SEQUENCE { version CMSVersion, originator [0] EXPLICIT
/// OriginatorIdentifierOrKey, ukm [1] EXPLICIT UserKeyingMaterial OPTIONAL,
/// keyEncryptionAlgorithm KeyEncryptionAlgorithmIdentifier, recipientEncryptedKeys
/// RecipientEncryptedKeys }` (RFC 5652 Section 6.2.2): the content-encryption key for one
/// or more recipients "that use the same key agreement algorithm and domain parameters".
#[derive(Asn1, Clone, Debug)]
pub struct KeyAgreeRecipientInfo<'a> {
    /// The syntax version: "It MUST always be 3."
    pub version: u8,
    /// The originator's key agreement public key, or what names it.
    #[asn1(explicit = 0)]
    pub originator: OriginatorIdentifierOrKey<'a>,
    /// The user keying material.
    #[asn1(explicit = 1)]
    pub ukm: Option<OctetString<'a>>,
    /// The key agreement algorithm, with the key wrap as its parameters.
    pub key_encryption_algorithm: AlgorithmIdentifier<'a>,
    /// Each recipient's identifier and encrypted key.
    pub recipient_encrypted_keys: SequenceOf<'a, RecipientEncryptedKey<'a>>,
}

impl<'a> KeyAgreeRecipientInfo<'a> {
    /// The encrypted key of the recipient whose certificate `rid` names, if there is one.
    ///
    /// # Errors
    /// [`CMSError::ASN1`] if a `RecipientEncryptedKey` is malformed.
    pub fn encrypted_key_for(
        &self,
        rid: &RecipientIdentifier<'_>,
    ) -> Result<Option<RecipientEncryptedKey<'a>>, CMSError> {
        for key in self.recipient_encrypted_keys.iter() {
            let key = key?;
            let named = match (&key.rid, rid) {
                (
                    KeyAgreeRecipientIdentifier::IssuerAndSerialNumber(a),
                    SignerIdentifier::IssuerAndSerialNumber(b),
                ) => a == b,
                (
                    KeyAgreeRecipientIdentifier::RKeyId(a),
                    SignerIdentifier::SubjectKeyIdentifier(b),
                ) => a.subject_key_identifier == *b,
                _ => false,
            };
            if named {
                return Ok(Some(key));
            }
        }
        Ok(None)
    }
}

/// `OriginatorIdentifierOrKey ::= CHOICE { issuerAndSerialNumber IssuerAndSerialNumber,
/// subjectKeyIdentifier [0] SubjectKeyIdentifier, originatorKey [1] OriginatorPublicKey }`
/// (RFC 5652 Section 6.2.2).
#[derive(Asn1, Clone, Debug)]
pub enum OriginatorIdentifierOrKey<'a> {
    /// The originator's certificate by its issuer's name and its serial number.
    IssuerAndSerialNumber(IssuerAndSerialNumber<'a>),
    /// The originator's certificate by the value of its subjectKeyIdentifier extension.
    #[asn1(implicit = 0)]
    SubjectKeyIdentifier(OctetString<'a>),
    /// The originator's public key itself, as an ephemeral key is sent.
    #[asn1(implicit = 1)]
    OriginatorKey(OriginatorPublicKey<'a>),
}

/// `OriginatorPublicKey ::= SEQUENCE { algorithm AlgorithmIdentifier, publicKey BIT STRING }`
/// (RFC 5652 Section 6.2.2).
#[derive(Asn1, Clone, Debug)]
pub struct OriginatorPublicKey<'a> {
    /// The key's algorithm.
    pub algorithm: AlgorithmIdentifier<'a>,
    /// The key.
    pub public_key: BitString<'a>,
}

/// `RecipientEncryptedKey ::= SEQUENCE { rid KeyAgreeRecipientIdentifier, encryptedKey
/// EncryptedKey }` (RFC 5652 Section 6.2.2).
#[derive(Asn1, Clone, Debug)]
pub struct RecipientEncryptedKey<'a> {
    /// The recipient's certificate.
    pub rid: KeyAgreeRecipientIdentifier<'a>,
    /// The content-encryption key under the pairwise key-encryption key.
    pub encrypted_key: OctetString<'a>,
}

/// `KeyAgreeRecipientIdentifier ::= CHOICE { issuerAndSerialNumber IssuerAndSerialNumber,
/// rKeyId [0] IMPLICIT RecipientKeyIdentifier }` (RFC 5652 Section 6.2.2).
#[derive(Asn1, Clone, Debug)]
pub enum KeyAgreeRecipientIdentifier<'a> {
    /// The certificate by its issuer's name and its serial number.
    IssuerAndSerialNumber(IssuerAndSerialNumber<'a>),
    /// The certificate by its key identifier.
    #[asn1(implicit = 0)]
    RKeyId(RecipientKeyIdentifier<'a>),
}

/// `RecipientKeyIdentifier ::= SEQUENCE { subjectKeyIdentifier SubjectKeyIdentifier, date
/// GeneralizedTime OPTIONAL, other OtherKeyAttribute OPTIONAL }` (RFC 5652 Section 6.2.2).
#[derive(Asn1, Clone, Debug)]
pub struct RecipientKeyIdentifier<'a> {
    /// The value of the certificate's subjectKeyIdentifier extension.
    pub subject_key_identifier: OctetString<'a>,
    /// Which of the recipient's previously distributed UKMs was used.
    pub date: Option<GeneralizedTime>,
    /// Anything else that locates the key, as encoded.
    pub other: Option<Any<'a>>,
}

/// `OtherRecipientInfo ::= SEQUENCE { oriType OBJECT IDENTIFIER, oriValue ANY DEFINED BY
/// oriType }` (RFC 5652 Section 6.2.5).
#[derive(Asn1, Clone, Debug)]
pub struct OtherRecipientInfo<'a> {
    /// The key management technique.
    pub ori_type: OID<'a>,
    /// What the technique defines, as encoded.
    pub ori_value: Any<'a>,
}

/// `KEMRecipientInfo ::= SEQUENCE { version CMSVersion, rid RecipientIdentifier, kem
/// KEMAlgorithmIdentifier, kemct OCTET STRING, kdf KeyDerivationAlgorithmIdentifier,
/// kekLength INTEGER (1..65535), ukm [0] EXPLICIT UserKeyingMaterial OPTIONAL, wrap
/// KeyEncryptionAlgorithmIdentifier, encryptedKey EncryptedKey }` (RFC 9629 Section 3), the
/// value of an `ori` recipient of type `id-ori-kem`.
#[derive(Asn1, Clone, Debug)]
#[allow(clippy::upper_case_acronyms)]
pub struct KEMRecipientInfo<'a> {
    /// "The version MUST be 0."
    pub version: u8,
    /// The recipient's certificate.
    pub rid: RecipientIdentifier<'a>,
    /// The KEM algorithm.
    pub kem: AlgorithmIdentifier<'a>,
    /// The KEM ciphertext for this recipient.
    pub kemct: OctetString<'a>,
    /// The key derivation function the key-encryption key comes from.
    pub kdf: AlgorithmIdentifier<'a>,
    /// The key-encryption key's length in octets.
    pub kek_length: u16,
    /// User keying material, an input to the derivation.
    #[asn1(explicit = 0)]
    pub ukm: Option<OctetString<'a>>,
    /// The key-encryption algorithm.
    pub wrap: AlgorithmIdentifier<'a>,
    /// The content-encryption key under the key-encryption key.
    pub encrypted_key: OctetString<'a>,
}

/// An `ori` recipient of type `id-ori-kem`, as written.
#[derive(Asn1)]
struct KemOri<'a> {
    ori_type: OID<'a>,
    ori_value: KEMRecipientInfo<'a>,
}

impl<'a> RecipientInfo<'a> {
    /// The `KEMRecipientInfo` of an `ori` recipient of type `id-ori-kem`, and `None` for
    /// any other recipient.
    ///
    /// # Errors
    /// [`CMSError::ASN1`] if the value is not a `KEMRecipientInfo`, or its version is not 0
    /// or its `kekLength` is 0.
    pub fn kem(&self) -> Result<Option<KEMRecipientInfo<'a>>, CMSError> {
        let RecipientInfo::Other(other) = self else { return Ok(None) };
        if other.ori_type != ID_ORI_KEM {
            return Ok(None);
        }
        let info: KEMRecipientInfo<'a> = other.ori_value.decode_as(&Config::DER)?;
        if info.version != 0 || info.kek_length == 0 {
            return Err(Error::new(ErrorKind::ConstraintViolated, 0).into());
        }
        Ok(Some(info))
    }

    /// The key-encryption algorithm and the encrypted key of a typed alternative.
    fn encrypted_key(&self) -> Option<(&AlgorithmIdentifier<'a>, &'a [u8])> {
        match self {
            RecipientInfo::KeyTrans(info) => {
                Some((&info.key_encryption_algorithm, info.encrypted_key.as_bytes()))
            }
            RecipientInfo::KEK(info) => {
                Some((&info.key_encryption_algorithm, info.encrypted_key.as_bytes()))
            }
            RecipientInfo::KeyAgree(_)
            | RecipientInfo::Password(_)
            | RecipientInfo::Other(_)
            | RecipientInfo::Unknown(_) => None,
        }
    }
}

impl<'a> EnvelopedData<'a> {
    /// The algorithm the content is encrypted under, with its parameters.
    pub fn content_encryption_algorithm(&self) -> &AlgorithmIdentifier<'a> {
        &self.encrypted_content_info.content_encryption_algorithm
    }

    /// The recipients, in order.
    pub fn recipients(&self) -> SetOfIter<'a, RecipientInfo<'a>> {
        self.recipient_infos.iter()
    }

    /// The password recipients, in order: nothing in a message tells one from another, so
    /// a message with several is opened by trying each. Each try costs a PBKDF2 derivation
    /// of up to the unwrapper's iteration limit, and the message chooses how many entries
    /// there are.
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
    /// [`recipient_for_kek`](Self::recipient_for_kek): the content-encryption key is
    /// recovered with `unwrapper`, which holds the recipient's key and is of the entry's
    /// kind, a decryptor for the content-encryption algorithm is taken from `provider`,
    /// and the content is written into the front of `out`, which must be at least as long
    /// as the encrypted content. Returns the content's length; `out` is zeroized on an
    /// error.
    ///
    /// Nothing authenticates the content: enveloped-data has no integrity check, and a
    /// padding error from a CBC content is an error like any other here, which a caller
    /// answering an untrusted sender must not report differently from a wrong key.
    ///
    /// # Errors
    /// [`CMSError::UnsupportedRecipient`] for an entry that is not of the unwrapper's
    /// kind, a key agreement entry with no encrypted key chosen or with an originator
    /// named by a certificate and not sent as a key, and an alternative that is not typed;
    /// [`CMSError::NoEncryptedContent`] when the content is not in the message;
    /// [`CMSError::ASN1`] with [`ErrorKind::ConstraintViolated`] for a key agreement entry
    /// whose version is not 3 or whose originator key is not whole octets and a password
    /// entry whose version is not 0, and [`RecipientInfo::kem`]'s for a KEM entry;
    /// [`CMSError::PKIX`] with `PKIXError::AlgorithmMismatch` for a password entry that
    /// names no key derivation, and with `SymmetricCipherError::DecryptionFailed`, a wrong
    /// password's error, for one whose key is not a key of the content cipher; and the
    /// unwrapper's, the provider's and the decryptor's errors.
    pub fn decrypt_with_out<U, P, Kind>(
        &self,
        recipient: &Recipient<'_>,
        unwrapper: &U,
        provider: &P,
        out: &mut [u8],
    ) -> Result<usize, CMSError>
    where
        U: RecipientKeyUnwrapper<Kind>,
        P: InputDecryptorProvider,
    {
        zeroized_on_error(out, |out| {
            let ciphertext = self.ciphertext()?;
            let algorithm = &self.encrypted_content_info.content_encryption_algorithm;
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
        P: InputDecryptorProvider,
    {
        let mut out = alloc::vec![0u8; self.ciphertext()?.len()];
        let len = self.decrypt_with_out(recipient, unwrapper, provider, &mut out)?;
        // What a block cipher wrote past the content, its padding, goes with the rest.
        out.get_mut(len..).unwrap_or_default().fill(0);
        out.truncate(len);
        Ok(out)
    }

    /// [`decrypt_with_out`](Self::decrypt_with_out) with the content-encryption algorithms
    /// of [`AESInputDecryptorProvider::new`].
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

    /// [`decrypt_with`](Self::decrypt_with) with the content-encryption algorithms of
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

    fn ciphertext(&self) -> Result<&'a [u8], CMSError> {
        let content = self.encrypted_content_info.encrypted_content.as_ref();
        Ok(content.ok_or(CMSError::NoEncryptedContent)?.as_bytes())
    }

    fn decrypt_with_key<P: InputDecryptorProvider>(
        &self,
        provider: &P,
        key: &[u8],
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CMSError> {
        let algorithm = &self.encrypted_content_info.content_encryption_algorithm;
        Ok(provider.get(algorithm, key)?.decrypt_out(ciphertext, out)?)
    }
}

/// Recovers the content key of `recipient`, a key-transport or key-encryption-key one, with
/// `unwrapper`, and returns what `use_key` makes of it.
pub(in crate::cms) fn recipient_key<U: KeyUnwrapper, T>(
    recipient: &RecipientInfo<'_>,
    unwrapper: &U,
    use_key: impl FnOnce(&[u8]) -> Result<T, CMSError>,
) -> Result<T, CMSError> {
    let (algorithm, wrapped) = recipient.encrypted_key().ok_or(CMSError::UnsupportedRecipient)?;
    let unwrap = |staging: &mut [u8]| Ok(unwrapper.unwrap_out(algorithm, wrapped, staging)?);
    with_unwrapped_key(wrapped.len(), unwrap, use_key)
}

/// As [`recipient_key`], for a KEM recipient.
pub(in crate::cms) fn kem_recipient_key<U: KEMKeyUnwrapper, T>(
    recipient: &RecipientInfo<'_>,
    unwrapper: &U,
    use_key: impl FnOnce(&[u8]) -> Result<T, CMSError>,
) -> Result<T, CMSError> {
    let info = recipient.kem()?.ok_or(CMSError::UnsupportedRecipient)?;
    let encrypted = KEMEncryptedKey {
        kem: &info.kem,
        kemct: info.kemct.as_bytes(),
        kdf: &info.kdf,
        kek_len: info.kek_length,
        ukm: info.ukm.as_ref().map(|ukm| ukm.as_bytes()),
        wrap: &info.wrap,
        encrypted_key: info.encrypted_key.as_bytes(),
    };
    let unwrap = |staging: &mut [u8]| Ok(unwrapper.unwrap_out(&encrypted, staging)?);
    with_unwrapped_key(encrypted.encrypted_key.len(), unwrap, use_key)
}

/// As [`recipient_key`], for one recipient's key of a key agreement recipient.
pub(in crate::cms) fn key_agree_recipient_key<U: KeyAgreeKeyUnwrapper, T>(
    info: &KeyAgreeRecipientInfo<'_>,
    encrypted_key: &RecipientEncryptedKey<'_>,
    unwrapper: &U,
    use_key: impl FnOnce(&[u8]) -> Result<T, CMSError>,
) -> Result<T, CMSError> {
    // "It MUST always be 3."
    if info.version != 3 {
        return Err(Error::new(ErrorKind::ConstraintViolated, 0).into());
    }
    // An originator named by a certificate has a static key, which the caller would have
    // to supply.
    let OriginatorIdentifierOrKey::OriginatorKey(originator) = &info.originator else {
        return Err(CMSError::UnsupportedRecipient);
    };
    if originator.public_key.unused_bits() != 0 {
        return Err(Error::new(ErrorKind::ConstraintViolated, 0).into());
    }
    let encrypted = KeyAgreeEncryptedKey {
        originator_algorithm: &originator.algorithm,
        originator_public_key: originator.public_key.data(),
        ukm: info.ukm.as_ref().map(|ukm| ukm.as_bytes()),
        key_encryption_algorithm: &info.key_encryption_algorithm,
        encrypted_key: encrypted_key.encrypted_key.as_bytes(),
    };
    let unwrap = |staging: &mut [u8]| Ok(unwrapper.unwrap_out(&encrypted, staging)?);
    with_unwrapped_key(encrypted.encrypted_key.len(), unwrap, use_key)
}

/// As [`recipient_key`], for a password recipient.
#[cfg(feature = "pbe")]
pub(in crate::cms) fn password_recipient_key<T>(
    recipient: &RecipientInfo<'_>,
    unwrapper: &PBKDF2KeyUnwrapper<'_>,
    content_cipher: impl FnOnce(&[u8]) -> Result<(), PKIXError>,
    use_key: impl FnOnce(&[u8]) -> Result<T, CMSError>,
) -> Result<T, CMSError> {
    let RecipientInfo::Password(info) = recipient else {
        return Err(CMSError::UnsupportedRecipient);
    };
    // "It MUST always be 0."
    if info.version != 0 {
        return Err(Error::new(ErrorKind::ConstraintViolated, 0).into());
    }
    // "If this field is absent, the key-encryption key is supplied from an external
    // source", which a password is not.
    let kdf = info.key_derivation_algorithm.as_ref().ok_or(PKIXError::AlgorithmMismatch)?;
    let wrapped = info.encrypted_key.as_bytes();
    // RFC 3211 Section 2.3.2, step 1a: a key whose length is "not valid for the CEK
    // algorithm (eg not 16 or 24 bytes for triple DES)" means "the KEK was invalid", so a
    // key the content cipher does not take, or one longer than any key here, is reported
    // as a wrong password is. A key that long is cut to the longest there is, so that what
    // the provider says of the content's algorithm does not depend on the key's length.
    let too_long = Cell::new(false);
    let unwrap = |staging: &mut [u8]| {
        let len = unwrapper.unwrap_out(kdf, &info.key_encryption_algorithm, wrapped, staging)?;
        too_long.set(len > MAX_KEY_LEN);
        Ok(len.min(MAX_KEY_LEN))
    };
    let failed = || Err(PKIXError::Cipher(SymmetricCipherError::DecryptionFailed).into());
    with_key(wrapped.len(), unwrap, |key| match content_cipher(key) {
        Err(PKIXError::Cipher(_)) => failed(),
        taken => {
            taken?;
            if too_long.get() || check_key(key).is_err() {
                return failed();
            }
            use_key(key)
        }
    })
}

/// [`with_key`] for an unwrapper that may be the caller's. A key that is empty or all zero, which
/// is what one that wrote nothing leaves, is refused: anybody can protect a message under it.
fn with_unwrapped_key<T>(
    wrapped_len: usize,
    unwrap: impl FnOnce(&mut [u8]) -> Result<usize, CMSError>,
    use_key: impl FnOnce(&[u8]) -> Result<T, CMSError>,
) -> Result<T, CMSError> {
    with_key(wrapped_len, unwrap, |key| {
        check_key(key)?;
        use_key(key)
    })
}

fn with_key<T>(
    wrapped_len: usize,
    unwrap: impl FnOnce(&mut [u8]) -> Result<usize, CMSError>,
    use_key: impl FnOnce(&[u8]) -> Result<T, CMSError>,
) -> Result<T, CMSError> {
    // The key is unwrapped on the stack, into a buffer as long as its wrapped form, and
    // wiped from it.
    let mut key = [0u8; MAX_KEY_LEN];
    let mut staged = [0u8; MAX_WRAPPED_LEN];
    let copied =
        staged.get_mut(..wrapped_len).ok_or(CMSError::UnsupportedRecipient).and_then(|staging| {
            let key_len = unwrap(staging)?;
            let unwrapped = staging.get(..key_len).ok_or(CMSError::UnsupportedRecipient)?;
            let slot = key.get_mut(..key_len).ok_or(CMSError::UnsupportedRecipient)?;
            slot.copy_from_slice(unwrapped);
            Ok(key_len)
        });
    staged.fill(0);
    let result = copied.and_then(|key_len| use_key(key.get(..key_len).unwrap_or(&[])));
    key.fill(0);
    result
}

/// The recipients of a message being built: their encodings, at the front of the scratch
/// the content is then encrypted into.
pub(in crate::cms) struct Recipients<'s, const MAX_RECIPIENTS: usize> {
    scratch: Scratch<'s>,
    used: usize,
    recipients: [(usize, usize); MAX_RECIPIENTS],
    count: usize,
    all_version_0: bool,
    any_ori: bool,
    any_pwri: bool,
}

impl<'s, const MAX_RECIPIENTS: usize> Recipients<'s, MAX_RECIPIENTS> {
    pub(in crate::cms) fn new(scratch: Scratch<'s>) -> Self {
        Recipients {
            scratch,
            used: 0,
            recipients: [(0, 0); MAX_RECIPIENTS],
            count: 0,
            all_version_0: true,
            any_ori: false,
            any_pwri: false,
        }
    }

    /// A `kekri` recipient (RFC 5652 Section 6.2.3) for the content key `key`.
    pub(in crate::cms) fn add_kek<W: KeyWrapper>(
        &mut self,
        key_identifier: &[u8],
        wrapper: &W,
        key: &[u8],
        rng: &mut dyn RNG,
    ) -> Result<(), CMSError> {
        let (staged, len) = wrap(wrapper, key, rng)?;
        let recipient = RecipientInfo::KEK(KEKRecipientInfo {
            version: 4,
            kekid: KEKIdentifier {
                key_identifier: OctetString::new(key_identifier),
                date: None,
                other: None,
            },
            key_encryption_algorithm: wrapper.algorithm_identifier(),
            encrypted_key: OctetString::new(staged.get(..len).unwrap_or(&[])),
        });
        self.push(&recipient, false)
    }

    /// A `ktri` recipient (RFC 5652 Section 6.2.1) for the content key `key`.
    pub(in crate::cms) fn add_key_trans<W: KeyWrapper>(
        &mut self,
        rid: &RecipientIdentifier<'_>,
        wrapper: &W,
        key: &[u8],
        rng: &mut dyn RNG,
    ) -> Result<(), CMSError> {
        // "If the RecipientIdentifier is the CHOICE issuerAndSerialNumber, then the version
        // MUST be 0. If the RecipientIdentifier is subjectKeyIdentifier, then the version
        // MUST be 2."
        let version = match rid {
            SignerIdentifier::IssuerAndSerialNumber(_) => 0,
            SignerIdentifier::SubjectKeyIdentifier(_) => 2,
        };
        let (staged, len) = wrap(wrapper, key, rng)?;
        let recipient = RecipientInfo::KeyTrans(KeyTransRecipientInfo {
            version,
            rid: rid.clone(),
            key_encryption_algorithm: wrapper.algorithm_identifier(),
            encrypted_key: OctetString::new(staged.get(..len).unwrap_or(&[])),
        });
        self.push(&recipient, version == 0)
    }

    /// A KEM recipient (RFC 9629 Section 3) for the content key `key`.
    pub(in crate::cms) fn add_kem<W: KEMKeyWrapper>(
        &mut self,
        rid: &RecipientIdentifier<'_>,
        wrapper: &W,
        key: &[u8],
        rng: &mut dyn RNG,
    ) -> Result<(), CMSError> {
        check_key(key)?;
        let mut kemct = [0u8; MAX_KEM_CT_LEN];
        let mut staged = [0u8; MAX_WRAPPED_LEN];
        let too_small = |required| Error::new(ErrorKind::InsufficientSize { required }, 0);
        let ct_len = wrapper.ciphertext_len();
        let kemct = kemct.get_mut(..ct_len).ok_or(too_small(ct_len))?;
        let wrapped_len = wrapper.wrapped_len(key.len());
        let staging = staged.get_mut(..wrapped_len).ok_or(too_small(wrapped_len))?;
        let (ct_len, wrapped_len) = wrapper.wrap_out(rng, key, kemct, staging)?;
        let recipient = Implicit::<4, _>(KemOri {
            ori_type: ID_ORI_KEM,
            ori_value: KEMRecipientInfo {
                version: 0,
                rid: rid.clone(),
                kem: wrapper.kem_algorithm(),
                kemct: OctetString::new(kemct.get(..ct_len).unwrap_or(&[])),
                kdf: wrapper.kdf_algorithm(),
                kek_length: wrapper.kek_len(),
                ukm: wrapper.ukm().map(OctetString::new),
                wrap: wrapper.wrap_algorithm(),
                encrypted_key: OctetString::new(staging.get(..wrapped_len).unwrap_or(&[])),
            },
        });
        self.push(&recipient, false)?;
        self.any_ori = true;
        Ok(())
    }

    /// A key agreement recipient (Section 6.2.2) of its own, with an originator's key
    /// `wrapper` generates for it.
    pub(in crate::cms) fn add_key_agree<W: KeyAgreeKeyWrapper>(
        &mut self,
        rid: &RecipientIdentifier<'_>,
        wrapper: &W,
        key: &[u8],
        rng: &mut dyn RNG,
    ) -> Result<(), CMSError> {
        check_key(key)?;
        let mut originator = [0u8; MAX_ORIGINATOR_KEY_LEN];
        let mut staged = [0u8; MAX_WRAPPED_LEN];
        let too_small = |required| Error::new(ErrorKind::InsufficientSize { required }, 0);
        let originator_len = wrapper.originator_public_key_len();
        let originator = originator.get_mut(..originator_len).ok_or(too_small(originator_len))?;
        let wrapped_len = wrapper.wrapped_len(key.len());
        let staging = staged.get_mut(..wrapped_len).ok_or(too_small(wrapped_len))?;
        let (originator_len, wrapped_len) = wrapper.wrap_out(rng, key, originator, staging)?;
        let rid = match rid {
            SignerIdentifier::IssuerAndSerialNumber(certificate) => {
                KeyAgreeRecipientIdentifier::IssuerAndSerialNumber(certificate.clone())
            }
            SignerIdentifier::SubjectKeyIdentifier(key_identifier) => {
                KeyAgreeRecipientIdentifier::RKeyId(RecipientKeyIdentifier {
                    subject_key_identifier: key_identifier.clone(),
                    date: None,
                    other: None,
                })
            }
        };
        let keys = [RecipientEncryptedKey {
            rid,
            encrypted_key: OctetString::new(staging.get(..wrapped_len).unwrap_or(&[])),
        }];
        let recipient = RecipientInfo::KeyAgree(KeyAgreeRecipientInfo {
            version: 3,
            originator: OriginatorIdentifierOrKey::OriginatorKey(OriginatorPublicKey {
                algorithm: wrapper.originator_algorithm(),
                public_key: BitString::new(0, originator.get(..originator_len).unwrap_or(&[]))?,
            }),
            ukm: wrapper.ukm().map(OctetString::new),
            key_encryption_algorithm: wrapper.key_encryption_algorithm(),
            recipient_encrypted_keys: SequenceOf::from_slice(&keys),
        });
        self.push(&recipient, false)
    }

    /// A `pwri` recipient (RFC 5652 Section 6.2.4) for the content key `key`.
    #[cfg(feature = "pbe")]
    pub(in crate::cms) fn add_password<W: PasswordKeyWrapper>(
        &mut self,
        wrapper: &W,
        key: &[u8],
        rng: &mut dyn RNG,
    ) -> Result<(), CMSError> {
        let mut staged = [0u8; MAX_WRAPPED_LEN];
        let mut parameters = [0u8; KEY_ENCRYPTION_PARAMETERS_LEN];
        let (key_encryption_algorithm, len) =
            wrapper.wrap_out(rng, key, &mut parameters, &mut staged)?;
        // The length is the wrapper's to refuse first.
        check_key(key)?;
        let recipient = RecipientInfo::Password(PasswordRecipientInfo {
            // "It MUST always be 0."
            version: 0,
            key_derivation_algorithm: Some(wrapper.key_derivation_algorithm()),
            key_encryption_algorithm,
            encrypted_key: OctetString::new(staged.get(..len).unwrap_or(&[])),
        });
        self.push(&recipient, true)?;
        self.any_pwri = true;
        Ok(())
    }

    fn push<R: Encode>(&mut self, recipient: &R, version_0: bool) -> Result<(), CMSError> {
        if self.count == MAX_RECIPIENTS {
            return Err(Error::new(ErrorKind::CapacityExceeded, 0).into());
        }
        self.scratch.reserve(self.used, recipient.encoded_len()?);
        let free = self.scratch.get_mut(self.used..).unwrap_or_default();
        let encoded = encode_to_slice(recipient, free)?.len();
        if let Some(slot) = self.recipients.get_mut(self.count) {
            *slot = (self.used, encoded);
        }
        self.used += encoded;
        self.count += 1;
        self.all_version_0 &= version_0;
        Ok(())
    }

    /// The version of an `EnvelopedData` with these recipients, no unprotectedAttrs, and an
    /// originatorInfo, if there is one, of X.509 certificates and CRLs alone (RFC 5652
    /// Section 6.1): 3 if "(any RecipientInfo structures include pwri) OR (any
    /// RecipientInfo structures include ori)", else 0 if "originatorInfo is absent" and
    /// "all RecipientInfo structures are version 0", else 2.
    pub(in crate::cms) fn enveloped_data_version(&self, originator_info: bool) -> u8 {
        match (self.any_ori || self.any_pwri, !originator_info && self.all_version_0) {
            (true, _) => 3,
            (false, true) => 0,
            (false, false) => 2,
        }
    }

    /// The octets of the scratch the recipients' encodings take.
    #[cfg(feature = "alloc")]
    pub(in crate::cms) fn used(&self) -> usize {
        self.used
    }

    /// Hands `write` the recipients as a DER `SET OF` and the rest of the scratch, which
    /// a scratch that grows has `room` octets of.
    ///
    /// # Errors
    /// [`ErrorKind::ConstraintViolated`] if there is no recipient ("There MUST be at least
    /// one element"), and `write`'s own.
    pub(in crate::cms) fn finish(
        mut self,
        room: usize,
        write: impl FnOnce(RawSet<'_>, &mut [u8]) -> Result<usize, CMSError>,
    ) -> Result<usize, CMSError> {
        if self.count == 0 {
            return Err(Error::new(ErrorKind::ConstraintViolated, 0).into());
        }
        self.scratch.reserve(self.used, room);
        let (recipients, free) = self.scratch.split_at_mut(self.used);
        // RecipientInfos is a SET OF, so under DER the encodings are in ascending order; an
        // insertion sort of the indices, compared on the bytes.
        let recipient = |i: usize| -> &[u8] {
            let (start, len) = self.recipients.get(i).copied().unwrap_or((0, 0));
            recipients.get(start..start + len).unwrap_or(&[])
        };
        let mut order: [usize; MAX_RECIPIENTS] = core::array::from_fn(|i| i);
        for i in 1..self.count {
            let mut j = i;
            while j > 0 {
                let before = order.get(j - 1).copied().unwrap_or(0);
                let here = order.get(j).copied().unwrap_or(0);
                if recipient(before) <= recipient(here) {
                    break;
                }
                order.swap(j - 1, j);
                j -= 1;
            }
        }
        let items: [&[u8]; MAX_RECIPIENTS] = core::array::from_fn(|i| {
            if i < self.count { recipient(order.get(i).copied().unwrap_or(0)) } else { &[] }
        });
        write(RawSet(items.get(..self.count).unwrap_or(&[])), free)
    }
}

/// Builds an enveloped-data message over content, `id-data` unless another type is
/// given: the recipients are added, each
/// with the [`KeyWrapper`] that encrypts the content-encryption key for it, and
/// [`finish_out`](Self::finish_out) encrypts the content with the [`OutputEncryptor`] the builder
/// was made with, whose key it is. `scratch` holds the recipients' encodings and then the
/// encrypted content.
///
/// `MAX_RECIPIENTS` bounds the recipients.
pub struct EnvelopedDataBuilder<'s, E, const MAX_RECIPIENTS: usize = 8> {
    pub(in crate::cms) encryptor: E,
    pub(in crate::cms) recipients: Recipients<'s, MAX_RECIPIENTS>,
    pub(in crate::cms) originator: OriginatorInfoOut<'s>,
    pub(in crate::cms) content_type: OID<'s>,
}

impl<'s, E: OutputEncryptor> EnvelopedDataBuilder<'s, E> {
    /// A builder for up to 8 recipients, with none yet, of a message whose content
    /// `encryptor` encrypts.
    pub fn new(scratch: &'s mut [u8], encryptor: E) -> Self {
        Self::new_bounded(scratch, encryptor)
    }

    /// As [`new`](Self::new), into a `Vec` that is lengthened as the recipients and the
    /// encrypted content need: an empty one will do. What it held is overwritten.
    #[cfg(feature = "alloc")]
    pub fn new_vec_backed(scratch: &'s mut alloc::vec::Vec<u8>, encryptor: E) -> Self {
        EnvelopedDataBuilder {
            encryptor,
            recipients: Recipients::new(Scratch::Growing(scratch)),
            originator: OriginatorInfoOut::NONE,
            content_type: ID_DATA,
        }
    }
}

impl<'s, E: OutputEncryptor, const MAX_RECIPIENTS: usize>
    EnvelopedDataBuilder<'s, E, MAX_RECIPIENTS>
{
    /// As [`new`](EnvelopedDataBuilder::new), for up to `MAX_RECIPIENTS` recipients:
    /// `EnvelopedDataBuilder::<_, 2>::new_bounded(scratch, encryptor)`.
    pub fn new_bounded(scratch: &'s mut [u8], encryptor: E) -> Self {
        EnvelopedDataBuilder {
            encryptor,
            recipients: Recipients::new(Scratch::Fixed(scratch)),
            originator: OriginatorInfoOut::NONE,
            content_type: ID_DATA,
        }
    }

    /// The originator's certificates, for an `originatorInfo` (RFC 5652 Section 6.1),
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
    /// The version does not depend on it (RFC 5652 Section 6.1).
    pub fn with_content_type(mut self, content_type: OID<'s>) -> Self {
        self.content_type = content_type;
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
    /// certificate's KEM public key. The message is then version 3.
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

    /// Adds a key agreement recipient by its certificate (RFC 5652 Section 6.2.2), as a
    /// `KeyAgreeRecipientInfo` of its own, with `wrapper` over the certificate's key
    /// agreement public key and an originator's key generated here.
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
    /// from the password, a `PBKDF2_PWRI_KEKKeyWrapper` or a `PBKDF2_AESKeyWrapper`. The
    /// message is then version 3.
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

    /// Encrypts `content` and writes the DER `ContentInfo` into the front
    /// of `out`, zeroized first and left so on every error, returning its length.
    ///
    /// # Errors
    /// [`CMSError::ASN1`] with [`ErrorKind::ConstraintViolated`] if there is no recipient
    /// ("There MUST be at least one element"), [`ErrorKind::InsufficientSize`] if the
    /// scratch or `out` is too small, and the encryptor's own.
    pub fn finish_out(self, content: &[u8], out: &mut [u8]) -> Result<usize, CMSError> {
        let encryptor = self.encryptor;
        let content_type = self.content_type;
        let originator = self.originator;
        let version = self.recipients.enveloped_data_version(originator.is_present());
        zeroized_on_error(out, |out| {
            self.recipients.finish(encryptor.encrypted_len(content.len()), |recipients, free| {
                // The identifier borrows the encryptor, which encrypting consumes: its
                // encoding is taken first.
                let mut algorithm = [0u8; 64];
                let algorithm_len =
                    encode_to_slice(&encryptor.algorithm_identifier(), &mut algorithm)?.len();
                let required = encryptor.encrypted_len(content.len());
                let ciphertext = free
                    .get_mut(..required)
                    .ok_or(Error::new(ErrorKind::InsufficientSize { required }, 0))?;
                let written = encryptor.encrypt_out(content, ciphertext)?;
                let enveloped = EnvelopedDataOut {
                    version,
                    originator,
                    recipients,
                    encrypted_content_info: EncryptedContentInfoOut {
                        content_type: &content_type,
                        algorithm: algorithm.get(..algorithm_len).unwrap_or(&[]),
                        encrypted_content: OctetString::new(
                            ciphertext.get(..written).unwrap_or(&[]),
                        ),
                    },
                };
                Ok(encode_to_slice(&ContentInfoOut(ID_ENVELOPED_DATA, &enveloped), out)?.len())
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
            + self.content_type.encoded_len()?
            + 256;
        crate::operator::written(capacity, |out| self.finish_out(content, out))
    }
}

/// `key` encrypted by `wrapper`, staged on the stack for the `RecipientInfo` to be encoded
/// around, with its length.
fn wrap<W: KeyWrapper>(
    wrapper: &W,
    key: &[u8],
    rng: &mut dyn RNG,
) -> Result<([u8; MAX_WRAPPED_LEN], usize), CMSError> {
    check_key(key)?;
    let mut staged = [0u8; MAX_WRAPPED_LEN];
    let required = wrapper.wrapped_len(key.len());
    let staging = staged
        .get_mut(..required)
        .ok_or(Error::new(ErrorKind::InsufficientSize { required }, 0))?;
    let len = wrapper.wrap_out(rng, key, staging)?;
    Ok((staged, len))
}

/// A `SET OF` of already-encoded elements, given in DER order.
pub(in crate::cms) struct RawSet<'a>(&'a [&'a [u8]]);

impl FixedTag for RawSet<'_> {
    const TAG: Tag = Tag::SET;
    const CONSTRUCTED: bool = true;
}

impl EncodeValue for RawSet<'_> {
    fn value_len(&self) -> Result<usize, Error> {
        Ok(self.0.iter().fold(0usize, |sum, item| sum.saturating_add(item.len())))
    }

    fn encode_value(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        self.0.iter().try_for_each(|item| w.write_bytes(item))
    }
}

/// `EncryptedContentInfo` over an already-encoded algorithm, encode-only.
pub(in crate::cms) struct EncryptedContentInfoOut<'a> {
    pub(in crate::cms) content_type: &'a OID<'a>,
    pub(in crate::cms) algorithm: &'a [u8],
    pub(in crate::cms) encrypted_content: OctetString<'a>,
}

impl FixedTag for EncryptedContentInfoOut<'_> {
    const TAG: Tag = Tag::SEQUENCE;
    const CONSTRUCTED: bool = true;
}

impl EncodeValue for EncryptedContentInfoOut<'_> {
    fn value_len(&self) -> Result<usize, Error> {
        let content = Implicit::<0, _>::encoded_len_of(&self.encrypted_content)?;
        Ok(self
            .content_type
            .encoded_len()?
            .saturating_add(self.algorithm.len())
            .saturating_add(content))
    }

    fn encode_value(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        w.write(self.content_type)?;
        w.write_bytes(self.algorithm)?;
        Implicit::<0, _>::encode_of(&self.encrypted_content, w)
    }
}

/// The `OriginatorInfo` a builder writes, encode-only: X.509 certificates and CRLs, each in
/// the order given, and absent when there are neither.
#[derive(Clone, Copy)]
pub(in crate::cms) struct OriginatorInfoOut<'a> {
    pub(in crate::cms) certificates: &'a [Certificate<'a>],
    pub(in crate::cms) crls: &'a [CertificateList<'a>],
}

impl OriginatorInfoOut<'_> {
    pub(in crate::cms) const NONE: Self = OriginatorInfoOut { certificates: &[], crls: &[] };

    /// Whether there is anything for an `originatorInfo` to hold.
    pub(in crate::cms) fn is_present(&self) -> bool {
        !self.certificates.is_empty() || !self.crls.is_empty()
    }

    /// The length of `originatorInfo [0] IMPLICIT OriginatorInfo OPTIONAL`.
    pub(in crate::cms) fn field_len(&self) -> Result<usize, Error> {
        if self.is_present() { Implicit::<0, _>::encoded_len_of(self) } else { Ok(0) }
    }

    /// Writes `originatorInfo [0] IMPLICIT OriginatorInfo OPTIONAL`.
    pub(in crate::cms) fn encode_field(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        if self.is_present() { Implicit::<0, _>::encode_of(self, w) } else { Ok(()) }
    }
}

impl FixedTag for OriginatorInfoOut<'_> {
    const TAG: Tag = Tag::SEQUENCE;
    const CONSTRUCTED: bool = true;
}

impl EncodeValue for OriginatorInfoOut<'_> {
    fn value_len(&self) -> Result<usize, Error> {
        let mut len = 0usize;
        if !self.certificates.is_empty() {
            let certs = SequenceOf::from_slice(self.certificates);
            len = len.saturating_add(Implicit::<0, _>::encoded_len_of(&certs)?);
        }
        if !self.crls.is_empty() {
            let crls = SequenceOf::from_slice(self.crls);
            len = len.saturating_add(Implicit::<1, _>::encoded_len_of(&crls)?);
        }
        Ok(len)
    }

    fn encode_value(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        // certs [0] and crls [1], IMPLICIT sets written in the order given.
        if !self.certificates.is_empty() {
            Implicit::<0, _>::encode_of(&SequenceOf::from_slice(self.certificates), w)?;
        }
        if !self.crls.is_empty() {
            Implicit::<1, _>::encode_of(&SequenceOf::from_slice(self.crls), w)?;
        }
        Ok(())
    }
}

/// `EnvelopedData` with an optional originator, recipients and encrypted content, encode-only.
struct EnvelopedDataOut<'a> {
    version: u8,
    originator: OriginatorInfoOut<'a>,
    recipients: RawSet<'a>,
    encrypted_content_info: EncryptedContentInfoOut<'a>,
}

impl FixedTag for EnvelopedDataOut<'_> {
    const TAG: Tag = Tag::SEQUENCE;
    const CONSTRUCTED: bool = true;
}

impl EncodeValue for EnvelopedDataOut<'_> {
    fn value_len(&self) -> Result<usize, Error> {
        let parts = [
            self.version.encoded_len()?,
            self.originator.field_len()?,
            self.recipients.encoded_len()?,
            self.encrypted_content_info.encoded_len()?,
        ];
        Ok(parts.iter().fold(0usize, |sum, len| sum.saturating_add(*len)))
    }

    fn encode_value(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        w.write(&self.version)?;
        self.originator.encode_field(w)?;
        w.write(&self.recipients)?;
        w.write(&self.encrypted_content_info)
    }
}

/// `ContentInfo` of the given type around its content, encode-only.
pub(in crate::cms) struct ContentInfoOut<'a, T>(
    pub(in crate::cms) OID<'static>,
    pub(in crate::cms) &'a T,
);

impl<T> FixedTag for ContentInfoOut<'_, T> {
    const TAG: Tag = Tag::SEQUENCE;
    const CONSTRUCTED: bool = true;
}

impl<T: Encode> EncodeValue for ContentInfoOut<'_, T> {
    fn value_len(&self) -> Result<usize, Error> {
        let content = Explicit::<0, _>::encoded_len_of(self.1)?;
        Ok(self.0.encoded_len()?.saturating_add(content))
    }

    fn encode_value(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        w.write(&self.0)?;
        Explicit::<0, _>::encode_of(self.1, w)
    }
}
