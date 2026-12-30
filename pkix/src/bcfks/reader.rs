//! What a reader does with the structures: the integrity check, then the store's data,
//! then its entries.
//!
//! The behaviour is that of `BcFKSKeyStoreSpi` in Bouncy Castle Java
//! (`prov/src/main/java/org/bouncycastle/jcajce/provider/keystore/bcfks`), which the
//! comments here name by its methods.

use crate::asn1::{Any, Config, ErrorKind, SequenceOf};
use crate::bcfks::decryptor::{EntryDecryptor, Purpose};
use crate::bcfks::structures::read_all;
use crate::bcfks::{
    BCFKSDecryptor, BCFKSError, EncryptedPrivateKeyData, EncryptedSecretKeyData, ObjectData,
    ObjectStore, ObjectStoreData, ObjectStoreIntegrityCheck, PbkdKeyData, SecretKeyData, StoreData,
    TYPE_CERTIFICATE, TYPE_PBKDF_KEY, TYPE_PRIVATE_KEY, TYPE_PROTECTED_PRIVATE_KEY,
    TYPE_PROTECTED_SECRET_KEY, TYPE_SECRET_KEY,
};
use crate::pkcs::PrivateKeyInfo;
use crate::x509::{AlgorithmIdentifier, Certificate};

/// What an entry's `data` is read under: the certificates in it are as their writer had
/// them, which need not be DER.
pub(in crate::bcfks) const ENTRY: Config = Config::BER;

/// An [`ObjectStore`] whose integrity check has passed, which is what its data is read
/// from: [`ObjectStore::verify_mac`] or one of its `verify_signature` methods makes one.
#[derive(Clone, Debug)]
pub struct VerifiedObjectStore<'a> {
    store_data: StoreData<'a>,
    /// The store's data as encoded.
    raw: &'a [u8],
    /// The algorithm of the integrity check that passed.
    integrity_algorithm: AlgorithmIdentifier<'a>,
    /// Whether the MAC verified only with scrypt's block size as its parallelization
    /// parameter.
    legacy_scrypt: bool,
}

impl<'a> ObjectStore<'a> {
    /// Verifies the store's MAC under `decryptor`'s password: HMAC with SHA-512 or
    /// SHA3-512 over the store's data as encoded, keyed by PBKDF2 or scrypt for
    /// `INTEGRITY_CHECK`.
    ///
    /// # Errors
    /// [`BCFKSError::IntegrityCheckMismatch`] if the store is signed, and as
    /// [`BCFKSError::PKIX`]: [`PKIXError::MAC`](crate::PKIXError::MAC) if the MAC does not
    /// verify, which is how a wrong password shows unless scrypt's older reading, tried
    /// after it, is over a limit,
    /// [`PKIXError::AlgorithmMismatch`](crate::PKIXError::AlgorithmMismatch) for an
    /// algorithm not served or a derivation that leaves out `keyLength`, and
    /// [`PKIXError::NotAcceptedByPolicy`](crate::PKIXError::NotAcceptedByPolicy) for work
    /// or memory over `decryptor`'s limits, a derivation of less work than
    /// [`MIN_ITERATIONS`](crate::operator::mac::MIN_ITERATIONS) and a key of fewer than
    /// [`MIN_PBMAC1_KEY_LEN`](crate::operator::mac::MIN_PBMAC1_KEY_LEN) octets; and
    /// [`BCFKSError::ASN1`] for parameters that do not decode, a PBKDF2 count of zero
    /// among them.
    pub fn verify_mac(
        &self,
        decryptor: &BCFKSDecryptor<'_>,
    ) -> Result<VerifiedObjectStore<'a>, BCFKSError> {
        let ObjectStoreIntegrityCheck::Mac(check) = &self.integrity_check else {
            return Err(BCFKSError::IntegrityCheckMismatch);
        };
        let legacy_scrypt = decryptor.verify_mac(check, self.store_data.raw())?;
        self.verified(&check.mac_algorithm, legacy_scrypt)
    }

    /// This store, its integrity check under `integrity_algorithm` having passed.
    pub(in crate::bcfks) fn verified(
        &self,
        integrity_algorithm: &AlgorithmIdentifier<'a>,
        legacy_scrypt: bool,
    ) -> Result<VerifiedObjectStore<'a>, BCFKSError> {
        Ok(VerifiedObjectStore {
            store_data: self.store_data()?,
            raw: self.store_data.raw(),
            integrity_algorithm: integrity_algorithm.clone(),
            legacy_scrypt,
        })
    }
}

/// The most pairs of aliases compared for store data of `len` octets, 16 to an octet:
/// comparing every alias with every other is quadratic in the number of entries.
pub(in crate::bcfks) const fn alias_comparisons(len: usize) -> usize {
    len.saturating_mul(16)
}

impl VerifiedObjectStore<'_> {
    /// A length of `out` that serves [`store_data_out`](Self::store_data_out).
    pub const fn store_data_out_len(&self) -> usize {
        match &self.store_data {
            StoreData::Encrypted(data) => data.encrypted_content.as_bytes().len(),
            StoreData::Plain => self.raw.len(),
        }
    }

    /// The store's data, decrypted under `decryptor`'s password into `out` and read
    /// there, or copied there if the store is not encrypted. `out` is zeroized first and
    /// left so on every error.
    ///
    /// What is returned has been checked as a whole: its version is 1, the integrity
    /// algorithm it names is the one of the check that passed, every entry is of a known
    /// type and no two have the same alias.
    ///
    /// # Errors
    /// As [`BCFKSError::PKIX`],
    /// [`PKIXError::Cipher`](crate::PKIXError::Cipher) with
    /// [`SymmetricCipherError::DecryptionFailed`](bouncycastle_core::errors::SymmetricCipherError::DecryptionFailed)
    /// if the data does not open,
    /// [`PKIXError::AlgorithmMismatch`](crate::PKIXError::AlgorithmMismatch) for
    /// encryption that is not PBES2 with AES-256 in CCM or as the key wrap with padding
    /// under PBKDF2 with HMAC over SHA-512 or SHA3-512 or scrypt, and
    /// [`PKIXError::NotAcceptedByPolicy`](crate::PKIXError::NotAcceptedByPolicy) for
    /// work or memory over `decryptor`'s limits; for an `out` that is too short,
    /// [`BCFKSError::ASN1`] or, of an encrypted store, the cipher's refusal;
    /// [`BCFKSError::ASN1`] for data that is not DER; and [`BCFKSError::UnsupportedVersion`],
    /// [`BCFKSError::IntegrityAlgorithmMismatch`], [`BCFKSError::UnknownEntryType`],
    /// [`BCFKSError::DuplicateAlias`] and [`BCFKSError::TooManyEntries`] for what the
    /// checks above refuse.
    pub fn store_data_out<'o>(
        &self,
        decryptor: &BCFKSDecryptor<'_>,
        out: &'o mut [u8],
    ) -> Result<ObjectStoreData<'o>, BCFKSError> {
        out.fill(0);
        let len = match self.open(decryptor, out) {
            Ok(len) => len,
            Err(e) => {
                out.fill(0);
                return Err(e);
            }
        };
        // Checked while `out` can still be cleared, then read as the value that borrows it.
        if let Err(e) = self.check(out.get(..len).unwrap_or_default()) {
            out.fill(0);
            return Err(e);
        }
        let out: &'o [u8] = out;
        Ok(read_all(out.get(..len).unwrap_or_default(), &Config::DER)?)
    }

    /// Writes the store's data to the front of `out`, and returns its length.
    fn open(&self, decryptor: &BCFKSDecryptor<'_>, out: &mut [u8]) -> Result<usize, BCFKSError> {
        match &self.store_data {
            StoreData::Encrypted(data) => Ok(decryptor.decrypt_out(
                None,
                Purpose::StoreEncryption,
                self.legacy_scrypt,
                &data.encryption_algorithm,
                data.encrypted_content.as_bytes(),
                out,
            )?),
            StoreData::Plain => {
                let short = ErrorKind::InsufficientSize { required: self.raw.len() };
                out.get_mut(..self.raw.len())
                    .ok_or(crate::asn1::Error::new(short, 0))?
                    .copy_from_slice(self.raw);
                Ok(self.raw.len())
            }
        }
    }

    /// What `engineLoad` checks of `der` as the store's data, and what this reader adds.
    fn check(&self, der: &[u8]) -> Result<(), BCFKSError> {
        let data: ObjectStoreData<'_> = read_all(der, &Config::DER)?;
        if data.version != 1 {
            return Err(BCFKSError::UnsupportedVersion);
        }
        // "storeData integrity algorithm does not match store integrity algorithm".
        if data.integrity_algorithm != self.integrity_algorithm {
            return Err(BCFKSError::IntegrityAlgorithmMismatch);
        }
        let mut left = alias_comparisons(der.len());
        let mut entries = data.object_data_sequence.iter();
        while let Some(entry) = entries.next() {
            let entry = entry?;
            if entry.entry_type > TYPE_PBKDF_KEY {
                return Err(BCFKSError::UnknownEntryType);
            }
            for other in entries.clone() {
                left = left.checked_sub(1).ok_or(BCFKSError::TooManyEntries)?;
                if other?.identifier == entry.identifier {
                    return Err(BCFKSError::DuplicateAlias);
                }
            }
        }
        Ok(())
    }
}

impl<'a> ObjectStoreData<'a> {
    /// The entries, in the store's order.
    pub fn entries(&self) -> impl Iterator<Item = Result<ObjectData<'a>, BCFKSError>> + 'a {
        self.object_data_sequence.iter().map(|entry| Ok(entry?))
    }

    /// The first entry with the alias `alias`, which is matched octet for octet.
    ///
    /// # Errors
    /// [`BCFKSError::ASN1`] for an entry that does not decode.
    pub fn entry(&self, alias: &str) -> Result<Option<ObjectData<'a>>, BCFKSError> {
        for entry in self.object_data_sequence.iter() {
            let entry = entry?;
            if entry.identifier.as_str() == alias {
                return Ok(Some(entry));
            }
        }
        Ok(None)
    }
}

impl<'a> ObjectData<'a> {
    /// The certificate of a certificate entry ([`TYPE_CERTIFICATE`]).
    ///
    /// # Errors
    /// [`BCFKSError::TypeMismatch`] for an entry of another type, and what
    /// [`Certificate::from_ber_with`] refuses.
    pub fn certificate(&self) -> Result<Certificate<'a>, BCFKSError> {
        if self.entry_type != TYPE_CERTIFICATE {
            return Err(BCFKSError::TypeMismatch);
        }
        Ok(Certificate::from_ber_with(self.data.as_bytes(), &ENTRY)?)
    }

    /// What a private key entry holds ([`TYPE_PRIVATE_KEY`],
    /// [`TYPE_PROTECTED_PRIVATE_KEY`]): the encrypted key and its certificates.
    ///
    /// # Errors
    /// [`BCFKSError::TypeMismatch`] for an entry of another type, and
    /// [`BCFKSError::ASN1`] for data that does not decode.
    pub fn private_key(&self) -> Result<EncryptedPrivateKeyData<'a>, BCFKSError> {
        if self.entry_type != TYPE_PRIVATE_KEY && self.entry_type != TYPE_PROTECTED_PRIVATE_KEY {
            return Err(BCFKSError::TypeMismatch);
        }
        Ok(read_all(self.data.as_bytes(), &ENTRY)?)
    }

    /// What a secret key entry holds ([`TYPE_SECRET_KEY`], [`TYPE_PROTECTED_SECRET_KEY`]):
    /// the encrypted key.
    ///
    /// # Errors
    /// [`BCFKSError::TypeMismatch`] for an entry of another type, and
    /// [`BCFKSError::ASN1`] for data that does not decode.
    pub fn secret_key(&self) -> Result<EncryptedSecretKeyData<'a>, BCFKSError> {
        if self.entry_type != TYPE_SECRET_KEY && self.entry_type != TYPE_PROTECTED_SECRET_KEY {
            return Err(BCFKSError::TypeMismatch);
        }
        Ok(read_all(self.data.as_bytes(), &ENTRY)?)
    }

    /// What a password-based key entry holds ([`TYPE_PBKDF_KEY`]): the encrypted key.
    ///
    /// # Errors
    /// [`BCFKSError::TypeMismatch`] for an entry of another type, and
    /// [`BCFKSError::ASN1`] for data that does not decode.
    pub fn pbkd_key(&self) -> Result<EncryptedPbkdKeyData<'a>, BCFKSError> {
        if self.entry_type != TYPE_PBKDF_KEY {
            return Err(BCFKSError::TypeMismatch);
        }
        Ok(EncryptedPbkdKeyData(read_all(self.data.as_bytes(), &ENTRY)?))
    }
}

/// The certificates of a private key entry or of a store's signature: the key's or the
/// signer's own first, then its issuer, and so on, as the writer was given them. Nothing
/// in them has been validated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Certificates<'a>(SequenceOf<'a, Any<'a>>);

impl<'a> Certificates<'a> {
    pub(in crate::bcfks) fn new(certificates: &SequenceOf<'a, Any<'a>>) -> Self {
        Certificates(certificates.clone())
    }

    /// How many certificates there are.
    pub const fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there are none.
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The encoding of each certificate.
    pub fn iter_der(&self) -> impl Iterator<Item = Result<&'a [u8], BCFKSError>> + 'a {
        self.0.iter().map(|certificate| Ok(certificate?.raw()))
    }

    /// The certificates.
    pub fn iter(&self) -> impl Iterator<Item = Result<Certificate<'a>, BCFKSError>> + 'a {
        self.iter_der().map(|der| Ok(Certificate::from_ber_with(der?, &ENTRY)?))
    }
}

/// Decrypts `ciphertext` for `purpose` into `out`, which is zeroized first, and returns
/// what it opened to if `reads` accepts it; `out` is left zeroized on every error.
fn opened<'o>(
    decryptor: &impl EntryDecryptor,
    purpose: Purpose,
    algorithm: &AlgorithmIdentifier<'_>,
    ciphertext: &[u8],
    out: &'o mut [u8],
    reads: impl FnOnce(&[u8]) -> Result<(), BCFKSError>,
) -> Result<&'o [u8], BCFKSError> {
    let len = decryptor.decrypt_entry_out(purpose, algorithm, ciphertext, out)?;
    if let Err(e) = reads(out.get(..len).unwrap_or_default()) {
        out.fill(0);
        return Err(e);
    }
    let out: &'o [u8] = out;
    Ok(out.get(..len).unwrap_or_default())
}

impl<'a> EncryptedPrivateKeyData<'a> {
    /// The key's certificates.
    pub fn certificate_chain(&self) -> Certificates<'a> {
        Certificates::new(&self.certificates)
    }

    /// The private key, decrypted under `decryptor`'s password, the entry's, for
    /// `PRIVATE_KEY_ENCRYPTION`, into `out` and read there; where the entry's password is
    /// not the store's, `decryptor` is the store's [`under`](BCFKSDecryptor::under) the
    /// entry's, so that one total covers the store. `out` must be as long as the
    /// encrypted key; it is zeroized first and left so on every error, and clearing it
    /// after use is the caller's.
    ///
    /// # Errors
    /// Those [`VerifiedObjectStore::store_data_out`] has for a decryption, a wrong
    /// password being
    /// [`SymmetricCipherError::DecryptionFailed`](bouncycastle_core::errors::SymmetricCipherError::DecryptionFailed),
    /// and [`BCFKSError::ASN1`] for a key that does not decode.
    pub fn private_key_info_out<'o>(
        &self,
        decryptor: &impl EntryDecryptor,
        out: &'o mut [u8],
    ) -> Result<PrivateKeyInfo<'o>, BCFKSError> {
        let key = &self.encrypted_private_key_info;
        let (algorithm, ciphertext) = (&key.encryption_algorithm, key.encrypted_data.as_bytes());
        let purpose = Purpose::PrivateKeyEncryption;
        let der = opened(decryptor, purpose, algorithm, ciphertext, out, |der| {
            Ok(PrivateKeyInfo::from_ber_with(der, &ENTRY).map(|_| ())?)
        })?;
        Ok(PrivateKeyInfo::from_ber_with(der, &ENTRY)?)
    }
}

impl EncryptedSecretKeyData<'_> {
    /// The secret key, decrypted under `decryptor`'s password, the entry's, for
    /// `SECRET_KEY_ENCRYPTION`, into `out` and read there, as
    /// [`EncryptedPrivateKeyData::private_key_info_out`] reads a private key.
    ///
    /// # Errors
    /// As [`EncryptedPrivateKeyData::private_key_info_out`].
    pub fn secret_key_out<'o>(
        &self,
        decryptor: &impl EntryDecryptor,
        out: &'o mut [u8],
    ) -> Result<SecretKeyData<'o>, BCFKSError> {
        let (algorithm, ciphertext) =
            (&self.key_encryption_algorithm, self.encrypted_key_data.as_bytes());
        let purpose = Purpose::SecretKeyEncryption;
        let der = opened(decryptor, purpose, algorithm, ciphertext, out, |der| {
            Ok(read_all::<SecretKeyData<'_>>(der, &ENTRY).map(|_| ())?)
        })?;
        Ok(read_all(der, &ENTRY)?)
    }
}

/// What a password-based key entry holds: a [`PbkdKeyData`] encrypted as a secret key is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedPbkdKeyData<'a>(EncryptedSecretKeyData<'a>);

impl<'a> EncryptedPbkdKeyData<'a> {
    /// The structure as it is encoded.
    pub const fn as_encrypted_secret_key_data(&self) -> &EncryptedSecretKeyData<'a> {
        &self.0
    }

    /// The key, decrypted under `decryptor`'s password, the entry's, for
    /// `SECRET_KEY_ENCRYPTION`, into `out` and read there, as
    /// [`EncryptedPrivateKeyData::private_key_info_out`] reads a private key.
    ///
    /// # Errors
    /// As [`EncryptedPrivateKeyData::private_key_info_out`].
    pub fn pbkd_key_out<'o>(
        &self,
        decryptor: &impl EntryDecryptor,
        out: &'o mut [u8],
    ) -> Result<PbkdKeyData<'o>, BCFKSError> {
        let (algorithm, ciphertext) =
            (&self.0.key_encryption_algorithm, self.0.encrypted_key_data.as_bytes());
        let purpose = Purpose::SecretKeyEncryption;
        let der = opened(decryptor, purpose, algorithm, ciphertext, out, |der| {
            Ok(read_all::<PbkdKeyData<'_>>(der, &ENTRY).map(|_| ())?)
        })?;
        Ok(read_all(der, &ENTRY)?)
    }
}
