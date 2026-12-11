//! The structures of RFC 7292 and what a reader does with them.

use core::num::NonZeroU32;

use bouncycastle_digest::sha1::SHA1;
use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512};
use bouncycastle_utils::ct::ct_eq_bytes;
use bouncycastle_utils::secret::Secret;

use crate::PkixError;
use crate::asn1::{
    Any, Asn1, BmpString, Config, OctetString, Oid, SequenceOf, SetOf, SliceReader, Tolerance,
    Tolerances,
};
use crate::cms::oid::{ID_DATA, ID_ENCRYPTED_DATA};
use crate::cms::{Attribute, ContentInfo, EncryptedData};
use crate::operator::mac::{
    DEFAULT_MAX_ITERATIONS, ID_PBMAC1, MAX_MAC_LEN, MacVerifierProvider,
    PasswordMacVerifierProvider,
};
use crate::operator::oid::{ID_SHA1, ID_SHA224, ID_SHA256, ID_SHA384, ID_SHA512};
use crate::operator::pbe::{ID_PBES2, PBES2Decryptor};
use crate::operator::{ContentVerifier, PasswordDecryptor, zeroized_on_error};
use crate::pkcs::{EncryptedPrivateKeyInfo, PrivateKeyInfo};
use crate::x509::{AlgorithmIdentifier, AlgorithmParameters, Certificate, CertificateList};

use crate::pkcs12::kdf::{self, pkcs_12PbeParams};
use crate::pkcs12::oid::{
    ID_CERT_BAG, ID_CRL_BAG, ID_FRIENDLY_NAME, ID_KEY_BAG, ID_LOCAL_KEY_ID,
    ID_PBE_WITH_SHA_AND_3_KEY_TRIPLE_DES_CBC, ID_PKCS8_SHROUDED_KEY_BAG, ID_SAFE_CONTENTS_BAG,
    ID_SECRET_BAG, ID_X509_CERTIFICATE, ID_X509_CRL,
};
use crate::pkcs12::{Pkcs12Error, Pkcs12Password};

/// DER, but for the order of a bag's attributes, which writers do not all sort, and for
/// `iterations` encoded at its default.
pub(in crate::pkcs12) const READ: Config = Config::DER.with_tolerances(
    Tolerances::NONE.with(Tolerance::UnsortedSetOf).with(Tolerance::EncodedDefault),
);

fn read_all<'a, T: crate::asn1::Decode<'a>>(
    der: &'a [u8],
    config: &Config,
) -> Result<T, Pkcs12Error> {
    let mut reader = SliceReader::new(der, config);
    let value = reader.read::<T>()?;
    reader.finish()?;
    Ok(value)
}

/// `PFX ::= SEQUENCE { version INTEGER {v3(3)}(v3,...), authSafe ContentInfo, macData
/// MacData OPTIONAL }` (RFC 7292 Section 4), "the outer integrity wrapper".
#[derive(Asn1, Clone)]
pub struct PFX<'a> {
    /// "The version shall be v3 for this version of this document."
    pub version: u8,
    /// A `ContentInfo` "whose contentType is signedData in public-key integrity mode and
    /// data in password integrity mode".
    pub auth_safe: ContentInfo<'a>,
    /// "Present only in password integrity".
    pub mac_data: Option<MacData<'a>>,
}

/// `MacData ::= SEQUENCE { mac DigestInfo, macSalt OCTET STRING, iterations INTEGER DEFAULT
/// 1 }` (RFC 7292 Section 4). With PBMAC1 the salt and the count are in the MAC's own
/// parameters, and the two here "MUST be ignored" (RFC 9579 Section 4).
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct MacData<'a> {
    /// The MAC's algorithm and value.
    pub mac: DigestInfo<'a>,
    /// The salt of the key derivation.
    pub mac_salt: OctetString<'a>,
    /// Its iteration count: "The default is for historical reasons and its use is
    /// deprecated." RFC 9579's test vectors encode the default, which is read.
    #[asn1(default = 1, tolerate(encoded_default))]
    pub iterations: u32,
}

/// `DigestInfo ::= SEQUENCE { digestAlgorithm DigestAlgorithmIdentifier, digest Digest }`
/// (PKCS #7, RFC 2315 Section 9.4), which in a [`MacData`] names the MAC's hash, or
/// `id-PBMAC1` with its parameters, and holds the MAC.
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct DigestInfo<'a> {
    /// The hash HMAC is over, or `id-PBMAC1`.
    pub digest_algorithm: AlgorithmIdentifier<'a>,
    /// The MAC.
    pub digest: OctetString<'a>,
}

impl<'a> PFX<'a> {
    /// Decodes a DER `PFX`, the whole of `der`. Nothing is verified:
    /// [`verify_mac`](Self::verify_mac) comes before any use of what the file holds.
    ///
    /// # Errors
    /// [`Pkcs12Error::Asn1`] for anything the DER rules refuse and trailing bytes: a file
    /// written in BER with constructed strings, as some writers' default is, is refused.
    /// [`Pkcs12Error::UnsupportedVersion`] for a version other than 3.
    pub fn from_der(der: &'a [u8]) -> Result<Self, Pkcs12Error> {
        let pfx: Self = read_all(der, &READ)?;
        if pfx.version != 3 {
            return Err(Pkcs12Error::UnsupportedVersion);
        }
        Ok(pfx)
    }

    /// The octets the MAC is over, "the contents of the Data" (Section 5.1 step 5B): the
    /// encoded `AuthenticatedSafe`.
    fn auth_safe_octets(&self) -> Result<&'a [u8], Pkcs12Error> {
        if self.auth_safe.content_type != ID_DATA {
            return Err(Pkcs12Error::NotPasswordIntegrity);
        }
        Ok(self.auth_safe.content.decode_as::<OctetString<'a>>(&Config::DER)?.as_bytes())
    }

    /// Verifies the file's MAC under `password`, accepting up to
    /// [`DEFAULT_MAX_ITERATIONS`]: with PBMAC1 (RFC 9579) under HMAC with SHA-2, or keyed
    /// by the derivation of RFC 7292 Appendix B under HMAC with SHA-1 or SHA-2.
    ///
    /// # Errors
    /// [`Pkcs12Error::NoMac`] if there is none, [`Pkcs12Error::NotPasswordIntegrity`] if
    /// the content is not data, and as [`Pkcs12Error::Operator`]:
    /// [`PkixError::Mac`] if the MAC does not verify, which is how a wrong password shows,
    /// [`PkixError::AlgorithmMismatch`] for an algorithm not served (SHA-512/224 and
    /// SHA-512/256 among them) or a count of zero, and
    /// [`PkixError::NotAcceptedByPolicy`] for a count above the limit, a salt above
    /// [`MAX_SALT_LEN`](crate::pkcs12::MAX_SALT_LEN) or PBMAC1 parameters that are refused.
    pub fn verify_mac(&self, password: &Pkcs12Password) -> Result<(), Pkcs12Error> {
        self.verify_mac_with_max_iterations(password, DEFAULT_MAX_ITERATIONS)
    }

    /// As [`verify_mac`](Self::verify_mac), accepting up to `max_iterations`: the work the
    /// file may ask for.
    ///
    /// # Errors
    /// Those of [`verify_mac`](Self::verify_mac).
    pub fn verify_mac_with_max_iterations(
        &self,
        password: &Pkcs12Password,
        max_iterations: u32,
    ) -> Result<(), Pkcs12Error> {
        let data = self.auth_safe_octets()?;
        let mac_data = self.mac_data.as_ref().ok_or(Pkcs12Error::NoMac)?;
        let algorithm = &mac_data.mac.digest_algorithm;
        let value = mac_data.mac.digest.as_bytes();
        if algorithm.algorithm == ID_PBMAC1 {
            let provider = PasswordMacVerifierProvider::new(password.as_utf8())
                .with_max_iterations(max_iterations)
                .with_key_length_required();
            let mut verifier = provider.verifier(algorithm)?;
            verifier.do_update(data);
            return Ok(verifier.do_verify_final(value)?);
        }
        if !matches!(algorithm.parameters, None | Some(AlgorithmParameters::Null(_))) {
            return Err(PkixError::AlgorithmMismatch.into());
        }
        if mac_data.iterations > max_iterations {
            return Err(PkixError::NotAcceptedByPolicy.into());
        }
        let iterations =
            NonZeroU32::new(mac_data.iterations).ok_or(PkixError::AlgorithmMismatch)?;
        let (bmp, salt) = (password.bmp(), mac_data.mac_salt.as_bytes());
        let mut mac = Secret::<[u8; MAX_MAC_LEN]>::new();
        let id = &algorithm.algorithm;
        let len = if *id == ID_SHA256 {
            kdf::mac_out::<SHA256>(bmp, salt, iterations, data, &mut mac)?
        } else if *id == ID_SHA1 {
            kdf::mac_out::<SHA1>(bmp, salt, iterations, data, &mut mac)?
        } else if *id == ID_SHA384 {
            kdf::mac_out::<SHA384>(bmp, salt, iterations, data, &mut mac)?
        } else if *id == ID_SHA512 {
            kdf::mac_out::<SHA512>(bmp, salt, iterations, data, &mut mac)?
        } else if *id == ID_SHA224 {
            kdf::mac_out::<SHA224>(bmp, salt, iterations, data, &mut mac)?
        } else {
            return Err(PkixError::AlgorithmMismatch.into());
        };
        if value.len() == len && ct_eq_bytes(mac.get(..len).unwrap_or_default(), value) {
            Ok(())
        } else {
            Err(PkixError::Mac(bouncycastle_core::errors::MACError::VerificationFailed).into())
        }
    }

    /// The `AuthenticatedSafe` the file holds.
    ///
    /// # Errors
    /// [`Pkcs12Error::NotPasswordIntegrity`] if the content is not data, and
    /// [`Pkcs12Error::Asn1`] if it does not decode.
    pub fn authenticated_safe(&self) -> Result<AuthenticatedSafe<'a>, Pkcs12Error> {
        Ok(AuthenticatedSafe(read_all(self.auth_safe_octets()?, &READ)?))
    }
}

/// `AuthenticatedSafe ::= SEQUENCE OF ContentInfo` (RFC 7292 Section 4.1), each holding a
/// [`SafeContents`]: data if it is not encrypted, encrypted-data if it is encrypted under a
/// password, and enveloped-data if under a public key.
#[derive(Clone)]
pub struct AuthenticatedSafe<'a>(SequenceOf<'a, ContentInfo<'a>>);

/// One element of an [`AuthenticatedSafe`].
#[derive(Clone)]
pub enum SafeContentsInfo<'a> {
    /// A `SafeContents` that is not encrypted.
    Plain(SafeContents<'a>),
    /// One encrypted under a password, which [`SafeContents::decrypt_out`] opens.
    Encrypted(EncryptedData<'a>),
    /// Content of another type, as encoded: enveloped-data, which is not served.
    Other(ContentInfo<'a>),
}

impl<'a> AuthenticatedSafe<'a> {
    /// The elements, in the file's order.
    pub fn iter(&self) -> impl Iterator<Item = Result<SafeContentsInfo<'a>, Pkcs12Error>> + 'a {
        self.0.iter().map(|info| {
            let info = info?;
            if info.content_type == ID_DATA {
                let octets = info.content.decode_as::<OctetString<'a>>(&Config::DER)?;
                Ok(SafeContentsInfo::Plain(SafeContents::from_der(octets.as_bytes())?))
            } else if info.content_type == ID_ENCRYPTED_DATA {
                Ok(SafeContentsInfo::Encrypted(info.content.decode_as(&READ)?))
            } else {
                Ok(SafeContentsInfo::Other(info))
            }
        })
    }
}

/// `SafeContents ::= SEQUENCE OF SafeBag` (RFC 7292 Section 4.2).
#[derive(Clone)]
pub struct SafeContents<'a>(SequenceOf<'a, SafeBag<'a>>);

impl<'a> SafeContents<'a> {
    /// Decodes a DER `SafeContents`, the whole of `der`.
    ///
    /// # Errors
    /// [`Pkcs12Error::Asn1`] if it does not decode; what a wrong password leaves of an
    /// encrypted one, when the padding happened to be valid, is reported so.
    pub fn from_der(der: &'a [u8]) -> Result<Self, Pkcs12Error> {
        Ok(SafeContents(read_all(der, &READ)?))
    }

    /// Decrypts an encrypted `SafeContents` with `decryptor` into the front of `out`,
    /// which must be at least as long as the encrypted content, and returns the length of
    /// what [`from_der`](Self::from_der) then reads there; `out` is zeroized first and left
    /// so on every error.
    ///
    /// # Errors
    /// [`Pkcs12Error::TypeMismatch`] if the encrypted content is not data or is not in the
    /// file, and those of [`PasswordDecryptor::decrypt_out`], as
    /// [`Pkcs12Error::Operator`].
    pub fn decrypt_out(
        encrypted: &EncryptedData<'_>,
        decryptor: &impl PasswordDecryptor,
        out: &mut [u8],
    ) -> Result<usize, Pkcs12Error> {
        out.fill(0);
        let info = &encrypted.encrypted_content_info;
        if info.content_type != ID_DATA {
            return Err(Pkcs12Error::TypeMismatch);
        }
        let content = info.encrypted_content.as_ref().ok_or(Pkcs12Error::TypeMismatch)?;
        Ok(decryptor.decrypt_out(&info.content_encryption_algorithm, content.as_bytes(), out)?)
    }

    /// The bags, in the file's order.
    pub fn iter(&self) -> impl Iterator<Item = Result<SafeBag<'a>, Pkcs12Error>> + 'a {
        self.0.iter().map(|bag| Ok(bag?))
    }
}

/// `SafeBag ::= SEQUENCE { bagId BAG-TYPE.&id, bagValue [0] EXPLICIT BAG-TYPE.&Type,
/// bagAttributes SET OF PKCS12Attribute OPTIONAL }` (RFC 7292 Section 4.2).
#[derive(Asn1, Clone)]
pub struct SafeBag<'a> {
    /// The type of the bag.
    pub bag_id: Oid<'a>,
    /// Its value, as encoded; [`value`](Self::value) types it.
    #[asn1(explicit = 0)]
    pub bag_value: Any<'a>,
    /// The attributes: "Other attributes are allowed" than the two with methods here.
    #[asn1(tolerate(unsorted_set_of))]
    pub bag_attributes: Option<SetOf<'a, Attribute<'a>>>,
}

/// What a [`SafeBag`] holds.
#[derive(Clone)]
pub enum BagValue<'a> {
    /// `KeyBag ::= PrivateKeyInfo`: a private key that is not encrypted.
    Key(PrivateKeyInfo<'a>),
    /// `PKCS8ShroudedKeyBag ::= EncryptedPrivateKeyInfo`.
    ShroudedKey(EncryptedPrivateKeyInfo<'a>),
    /// A certificate.
    Cert(CertBag<'a>),
    /// A CRL.
    Crl(CRLBag<'a>),
    /// "Miscellaneous personal secrets".
    Secret(SecretBag<'a>),
    /// A nested `SafeContents`.
    SafeContents(SafeContents<'a>),
    /// A bag of a type not known here, as encoded: "it should ignore any object
    /// identifiers that it is not familiar with" (Section 5.2).
    Other(Any<'a>),
}

impl<'a> SafeBag<'a> {
    /// The bag's value, by its type.
    ///
    /// # Errors
    /// [`Pkcs12Error::Asn1`] if the value is not what `bagId` says.
    pub fn value(&self) -> Result<BagValue<'a>, Pkcs12Error> {
        let (id, value) = (&self.bag_id, &self.bag_value);
        Ok(if *id == ID_KEY_BAG {
            BagValue::Key(value.decode_as(&READ)?)
        } else if *id == ID_PKCS8_SHROUDED_KEY_BAG {
            BagValue::ShroudedKey(value.decode_as(&READ)?)
        } else if *id == ID_CERT_BAG {
            BagValue::Cert(value.decode_as(&READ)?)
        } else if *id == ID_CRL_BAG {
            BagValue::Crl(value.decode_as(&READ)?)
        } else if *id == ID_SECRET_BAG {
            BagValue::Secret(value.decode_as(&READ)?)
        } else if *id == ID_SAFE_CONTENTS_BAG {
            BagValue::SafeContents(SafeContents(value.decode_as(&READ)?))
        } else {
            BagValue::Other(value.clone())
        })
    }

    /// The one value of the attribute `id`, if the bag has it.
    fn attribute(&self, id: &Oid<'_>) -> Result<Option<Any<'a>>, Pkcs12Error> {
        let Some(attributes) = &self.bag_attributes else { return Ok(None) };
        for attribute in attributes.iter() {
            let attribute = attribute?;
            if attribute.attr_type == *id {
                let mut values = attribute.attr_values.iter();
                return match (values.next(), values.next()) {
                    (Some(value), None) => Ok(Some(value?)),
                    _ => Err(Pkcs12Error::AttributeValueCount),
                };
            }
        }
        Ok(None)
    }

    /// The `friendlyName` attribute (RFC 2985 Section 5.5.1), the name a user knows the
    /// entry by.
    ///
    /// # Errors
    /// [`Pkcs12Error::AttributeValueCount`] unless it has one value ("friendlyName
    /// attributes must have a single attribute value"), [`Pkcs12Error::Asn1`] if that is
    /// not a BMPString.
    pub fn friendly_name(&self) -> Result<Option<BmpString<'a>>, Pkcs12Error> {
        Ok(match self.attribute(&ID_FRIENDLY_NAME)? {
            Some(value) => Some(value.decode_as(&Config::DER)?),
            None => None,
        })
    }

    /// The `localKeyId` attribute (RFC 2985 Section 5.5.2), which a key and its
    /// certificate share.
    ///
    /// # Errors
    /// [`Pkcs12Error::AttributeValueCount`] unless it has one value,
    /// [`Pkcs12Error::Asn1`] if that is not an OCTET STRING.
    pub fn local_key_id(&self) -> Result<Option<&'a [u8]>, Pkcs12Error> {
        Ok(match self.attribute(&ID_LOCAL_KEY_ID)? {
            Some(value) => Some(value.decode_as::<OctetString<'a>>(&Config::DER)?.as_bytes()),
            None => None,
        })
    }
}

/// `CertBag ::= SEQUENCE { certId BAG-TYPE.&id, certValue [0] EXPLICIT BAG-TYPE.&Type }`
/// (RFC 7292 Section 4.2.3).
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct CertBag<'a> {
    /// The type of certificate.
    pub cert_id: Oid<'a>,
    /// The certificate, in the form its type has.
    #[asn1(explicit = 0)]
    pub cert_value: Any<'a>,
}

impl<'a> CertBag<'a> {
    /// The DER of an `x509Certificate`, a "DER-encoded X.509 certificate stored in OCTET
    /// STRING".
    ///
    /// # Errors
    /// [`Pkcs12Error::TypeMismatch`] for another type of certificate,
    /// [`Pkcs12Error::Asn1`] if the value is not an OCTET STRING.
    pub fn x509_certificate_der(&self) -> Result<&'a [u8], Pkcs12Error> {
        if self.cert_id != ID_X509_CERTIFICATE {
            return Err(Pkcs12Error::TypeMismatch);
        }
        Ok(self.cert_value.decode_as::<OctetString<'a>>(&Config::DER)?.as_bytes())
    }

    /// The `x509Certificate`, decoded.
    ///
    /// # Errors
    /// Those of [`x509_certificate_der`](Self::x509_certificate_der) and of
    /// [`Certificate::from_der`].
    pub fn x509_certificate(&self) -> Result<Certificate<'a>, Pkcs12Error> {
        Ok(Certificate::from_der(self.x509_certificate_der()?)?)
    }
}

/// `CRLBag ::= SEQUENCE { crlId BAG-TYPE.&id, crltValue [0] EXPLICIT BAG-TYPE.&Type }`
/// (RFC 7292 Section 4.2.4).
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
pub struct CRLBag<'a> {
    /// The type of CRL.
    pub crl_id: Oid<'a>,
    /// The CRL, in the form its type has.
    #[asn1(explicit = 0)]
    pub crl_value: Any<'a>,
}

impl<'a> CRLBag<'a> {
    /// The DER of an `x509CRL`, a "DER-encoded X.509 CRL stored in OCTET STRING".
    ///
    /// # Errors
    /// [`Pkcs12Error::TypeMismatch`] for another type of CRL, [`Pkcs12Error::Asn1`] if
    /// the value is not an OCTET STRING.
    pub fn x509_crl_der(&self) -> Result<&'a [u8], Pkcs12Error> {
        if self.crl_id != ID_X509_CRL {
            return Err(Pkcs12Error::TypeMismatch);
        }
        Ok(self.crl_value.decode_as::<OctetString<'a>>(&Config::DER)?.as_bytes())
    }

    /// The `x509CRL`, decoded.
    ///
    /// # Errors
    /// Those of [`x509_crl_der`](Self::x509_crl_der) and of [`CertificateList::from_der`].
    pub fn x509_crl(&self) -> Result<CertificateList<'a>, Pkcs12Error> {
        Ok(CertificateList::from_der(self.x509_crl_der()?)?)
    }
}

/// `SecretBag ::= SEQUENCE { secretTypeId BAG-TYPE.&id, secretValue [0] EXPLICIT
/// BAG-TYPE.&Type }` (RFC 7292 Section 4.2.5). The standard defines no secret types.
#[derive(Asn1, Clone, PartialEq, Eq)]
pub struct SecretBag<'a> {
    /// The type of secret.
    pub secret_type_id: Oid<'a>,
    /// The secret, as encoded.
    #[asn1(explicit = 0)]
    pub secret_value: Any<'a>,
}

impl core::fmt::Debug for SecretBag<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SecretBag")
            .field("secret_type_id", &self.secret_type_id)
            .field("secret_value_len", &self.secret_value.raw().len())
            .finish()
    }
}

// What a file holds may be a private key, in a bag or in a `SafeContents` that is not
// encrypted, so these print the shape of a value and none of its content.

impl core::fmt::Debug for PFX<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PFX")
            .field("version", &self.version)
            .field("content_type", &self.auth_safe.content_type)
            .field("mac_data", &self.mac_data)
            .finish_non_exhaustive()
    }
}

impl core::fmt::Debug for AuthenticatedSafe<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AuthenticatedSafe").field("len", &self.0.len()).finish_non_exhaustive()
    }
}

impl core::fmt::Debug for SafeContentsInfo<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            SafeContentsInfo::Plain(safe) => f.debug_tuple("Plain").field(safe).finish(),
            SafeContentsInfo::Encrypted(encrypted) => f
                .debug_tuple("Encrypted")
                .field(&encrypted.encrypted_content_info.content_encryption_algorithm.algorithm)
                .finish(),
            SafeContentsInfo::Other(info) => {
                f.debug_tuple("Other").field(&info.content_type).finish()
            }
        }
    }
}

impl core::fmt::Debug for SafeContents<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SafeContents").field("len", &self.0.len()).finish_non_exhaustive()
    }
}

impl core::fmt::Debug for SafeBag<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SafeBag")
            .field("bag_id", &self.bag_id)
            .field("bag_value_len", &self.bag_value.raw().len())
            .field("has_attributes", &self.bag_attributes.is_some())
            .finish()
    }
}

impl core::fmt::Debug for BagValue<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            BagValue::Key(key) => f.debug_tuple("Key").field(key).finish(),
            BagValue::ShroudedKey(key) => {
                f.debug_tuple("ShroudedKey").field(&key.encryption_algorithm.algorithm).finish()
            }
            BagValue::Cert(bag) => f.debug_tuple("Cert").field(&bag.cert_id).finish(),
            BagValue::Crl(bag) => f.debug_tuple("Crl").field(&bag.crl_id).finish(),
            BagValue::Secret(bag) => f.debug_tuple("Secret").field(bag).finish(),
            BagValue::SafeContents(safe) => f.debug_tuple("SafeContents").field(safe).finish(),
            BagValue::Other(value) => f.debug_tuple("Other").field(&value.raw().len()).finish(),
        }
    }
}

/// The [`PasswordDecryptor`] for what a PKCS #12 file encrypts under its password: PBES2
/// as [`PBES2Decryptor`] serves it, and `pbeWithSHAAnd3-KeyTripleDES-CBC` (RFC 7292
/// Appendix C), which older files use. One is made by [`Pkcs12Password::decryptor`].
#[derive(Debug)]
pub struct Pkcs12Decryptor<'p> {
    password: &'p Pkcs12Password,
    max_iterations: u32,
}

impl Pkcs12Password {
    /// A decryptor under this password, accepting up to [`DEFAULT_MAX_ITERATIONS`].
    pub const fn decryptor(&self) -> Pkcs12Decryptor<'_> {
        Pkcs12Decryptor { password: self, max_iterations: DEFAULT_MAX_ITERATIONS }
    }
}

impl Pkcs12Decryptor<'_> {
    /// Accepts up to `max_iterations`: the work a file may ask of this decryptor.
    pub const fn with_max_iterations(mut self, max_iterations: u32) -> Self {
        self.max_iterations = max_iterations;
        self
    }

    fn decrypt_3des(
        &self,
        algorithm: &AlgorithmIdentifier<'_>,
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, PkixError> {
        let Some(AlgorithmParameters::Unknown(parameters)) = &algorithm.parameters else {
            return Err(PkixError::AlgorithmMismatch);
        };
        let parameters = parameters.decode_as::<pkcs_12PbeParams<'_>>(&Config::DER)?;
        if parameters.iterations > self.max_iterations {
            return Err(PkixError::NotAcceptedByPolicy);
        }
        let iterations =
            NonZeroU32::new(parameters.iterations).ok_or(PkixError::AlgorithmMismatch)?;
        let salt = parameters.salt.as_bytes();
        kdf::decrypt_3des_out(self.password.bmp(), salt, iterations, ciphertext, out)
    }
}

impl PasswordDecryptor for Pkcs12Decryptor<'_> {
    fn decrypt_out(
        &self,
        algorithm: &AlgorithmIdentifier<'_>,
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, PkixError> {
        if algorithm.algorithm == ID_PBES2 {
            PBES2Decryptor::new(self.password.as_utf8())
                .with_max_iterations(self.max_iterations)
                .decrypt_out(algorithm, ciphertext, out)
        } else if algorithm.algorithm == ID_PBE_WITH_SHA_AND_3_KEY_TRIPLE_DES_CBC {
            zeroized_on_error(out, |out| self.decrypt_3des(algorithm, ciphertext, out))
        } else {
            out.fill(0);
            Err(PkixError::AlgorithmMismatch)
        }
    }
}
