//! A BCFKS key store as a [`CredentialStore`].

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use bouncycastle_core::key_material::SecretVec;

use crate::PKIXError;
use crate::bcfks::{
    BCFKSDecryptor, BCFKSError, ObjectStore, TYPE_CERTIFICATE, TYPE_PRIVATE_KEY,
    TYPE_PROTECTED_PRIVATE_KEY, VerifiedObjectStore,
};
use crate::operator::{AnyPrivateKey, Credential, CredentialStore};
use crate::pkcs12::PKCS12Password;

struct KeyEntry {
    alias: String,
    // Boxed: an entry that moves as the list grows would leave its keys behind.
    key: Box<AnyPrivateKey>,
    certificates: Vec<u8>,
}

struct CertificateEntry {
    alias: String,
    der: Vec<u8>,
}

/// The private keys of a BCFKS key store with their certificate chains, and its
/// certificate entries, read into memory: a [`CredentialStore`] whose aliases are the
/// private key entries' and whose keys are [`AnyPrivateKey`]s.
///
/// Every private key entry is opened as the store is made, where Bouncy Castle Java opens
/// one when it is asked for: one that does not open under its password fails the whole
/// store, with an error that does not name the alias. A private key of a kind
/// [`AnyPrivateKey`] does not read (a key agreement key, an RSA
/// key of another size) is left out, as are the secret and password-based key entries,
/// which [`ObjectData`](crate::bcfks::ObjectData) reads.
///
/// ```no_run
/// use bouncycastle_pkix::bcfks::BCFKSCredentialStore;
/// use bouncycastle_pkix::operator::CredentialStore;
/// use bouncycastle_pkix::pkcs12::PKCS12Password;
///
/// # fn main() -> Result<(), Box<dyn core::error::Error>> {
/// let file = std::fs::read("server.bcfks")?;
/// let store = BCFKSCredentialStore::from_der(&file, &PKCS12Password::new("password")?)?;
/// for alias in store.aliases() {
///     let credential = store.credential(alias)?.expect("an alias the store gave");
///     println!("{alias}: {:?}, {credential:?}", credential.key().algorithm().algorithm);
/// }
/// # Ok(())
/// # }
/// ```
pub struct BCFKSCredentialStore {
    keys: Vec<KeyEntry>,
    certificates: Vec<CertificateEntry>,
}

impl BCFKSCredentialStore {
    /// The store of the file `der`, whose MAC is verified under `password` first, and
    /// whose data and private keys are then opened with it, at the limits of
    /// [`BCFKSDecryptor::new`].
    ///
    /// # Errors
    /// Those of [`ObjectStore::from_der`], [`ObjectStore::verify_mac`], which is how a
    /// wrong password shows, and [`from_verified`](Self::from_verified).
    pub fn from_der(der: &[u8], password: &PKCS12Password) -> Result<Self, BCFKSError> {
        let decryptor = BCFKSDecryptor::new(password);
        let verified = ObjectStore::from_der(der)?.verify_mac(&decryptor)?;
        Self::from_verified(&verified, &decryptor, &[])
    }

    /// The store of `verified`, whose data is opened under `decryptor`'s password, the
    /// store's, and each private key under the password `entry_passwords` pairs with its
    /// alias or, where it names none, under the store's. Everything is within
    /// `decryptor`'s limits.
    ///
    /// # Errors
    /// Those of [`VerifiedObjectStore::store_data_out`] and of
    /// [`EncryptedPrivateKeyData::private_key_info_out`](crate::bcfks::EncryptedPrivateKeyData::private_key_info_out),
    /// a key that does not open under its password among them, and as
    /// [`BCFKSError::PKIX`] what [`AnyPrivateKey::from_private_key_info`] reports of a
    /// key of a kind it reads that is not a valid one.
    pub fn from_verified(
        verified: &VerifiedObjectStore<'_>,
        decryptor: &BCFKSDecryptor<'_>,
        entry_passwords: &[(&str, &PKCS12Password)],
    ) -> Result<Self, BCFKSError> {
        // Wiped when dropped: the first holds what the store's password protects, the
        // second each key in turn.
        let len = verified.store_data_out_len();
        let (mut opened, mut scratch) = (SecretVec::new(len), SecretVec::new(len));
        let data = verified.store_data_out(decryptor, &mut opened)?;
        let (mut keys, mut certificates) = (Vec::new(), Vec::new());
        for entry in data.entries() {
            let entry = entry?;
            let alias = entry.identifier.as_str();
            if entry.entry_type == TYPE_CERTIFICATE {
                entry.certificate()?;
                let der = entry.data.as_bytes().to_vec();
                certificates.push(CertificateEntry { alias: alias.into(), der });
            } else if matches!(entry.entry_type, TYPE_PRIVATE_KEY | TYPE_PROTECTED_PRIVATE_KEY) {
                let key = entry.private_key()?;
                let password = entry_passwords.iter().find(|(name, _)| *name == alias);
                let password = password.map(|(_, password)| *password);
                let info = match password {
                    Some(password) => {
                        key.private_key_info_out(&decryptor.under(password), &mut scratch)
                    }
                    None => key.private_key_info_out(decryptor, &mut scratch),
                }?;
                let private_key = match AnyPrivateKey::from_private_key_info_boxed(&info) {
                    Ok(key) => key,
                    Err(PKIXError::UnsupportedKeyAlgorithm) => continue,
                    Err(e) => return Err(e.into()),
                };
                let mut chain = Vec::new();
                for der in key.certificate_chain().iter_der() {
                    chain.extend_from_slice(der?);
                }
                keys.push(KeyEntry { alias: alias.into(), key: private_key, certificates: chain });
            }
        }
        Ok(BCFKSCredentialStore { keys, certificates })
    }

    /// The alias of each private key entry, in the store's order.
    pub fn aliases(&self) -> impl Iterator<Item = &str> {
        self.keys.iter().map(|entry| entry.alias.as_str())
    }

    /// The key under `alias` as its own type, which also signs in pieces
    /// ([`AnyPrivateKey::signer`]).
    pub fn key(&self, alias: &str) -> Option<&AnyPrivateKey> {
        self.keys.iter().find(|entry| entry.alias == alias).map(|entry| &*entry.key)
    }

    /// The alias of each certificate entry, in the store's order.
    pub fn certificate_aliases(&self) -> impl Iterator<Item = &str> {
        self.certificates.iter().map(|entry| entry.alias.as_str())
    }

    /// The certificate entry under `alias`, as encoded: a certificate the store's writer
    /// put there by itself, as a Java `KeyStore` holds one it trusts. Whether to trust it
    /// is the caller's decision.
    pub fn certificate_der(&self, alias: &str) -> Option<&[u8]> {
        self.certificates.iter().find(|entry| entry.alias == alias).map(|entry| &*entry.der)
    }
}

impl CredentialStore for BCFKSCredentialStore {
    fn for_each_alias(&self, visit: &mut dyn FnMut(&str)) -> Result<(), PKIXError> {
        self.aliases().for_each(visit);
        Ok(())
    }

    fn credential(&self, alias: &str) -> Result<Option<Credential<'_>>, PKIXError> {
        let entry = self.keys.iter().find(|entry| entry.alias == alias);
        Ok(entry.map(|entry| Credential::new(&*entry.key, &entry.certificates)))
    }
}

/// The aliases: nothing of the keys.
impl core::fmt::Debug for BCFKSCredentialStore {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BCFKSCredentialStore")
            .field("keys", &self.aliases().collect::<Vec<_>>())
            .field("certificates", &self.certificate_aliases().collect::<Vec<_>>())
            .finish()
    }
}
