//! A PKCS #12 file as a [`CredentialStore`].

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use bouncycastle_core::key_material::SecretVec;

use crate::PKIXError;
use crate::operator::{AnyPrivateKey, Credential, CredentialStore};
use crate::pkcs12::{PFX, PKCS12Error, PKCS12Password};

struct Entry {
    alias: String,
    // Boxed: an entry that moves as the list grows would leave its keys behind.
    key: Box<AnyPrivateKey>,
    certificates: Vec<u8>,
}

/// The keys of a PKCS #12 file and their certificate chains, read into memory: a
/// [`CredentialStore`] whose aliases are the key bags' friendly names and whose keys are
/// [`AnyPrivateKey`]s.
///
/// An entry is a key bag with a friendly name, plain or shrouded, whose key is of a kind
/// [`AnyPrivateKey`] reads; a key of another kind (a key agreement key, an RSA key of
/// another size) and a key with no name are left out, as is every certificate that is not in a key's chain. A
/// chain is what [`PFX::certificate_chain_out`] finds for the key's name, and is empty if
/// the file has no certificate for it.
///
/// ```no_run
/// use bouncycastle_pkix::operator::CredentialStore;
/// use bouncycastle_pkix::pkcs12::{PFXCredentialStore, PKCS12Password};
///
/// # fn main() -> Result<(), Box<dyn core::error::Error>> {
/// let file = std::fs::read("server.p12")?;
/// let store = PFXCredentialStore::from_ber(&file, &PKCS12Password::new("password")?)?;
/// for alias in store.aliases() {
///     let credential = store.credential(alias)?.expect("an alias the store gave");
///     println!("{alias}: {:?}, {credential:?}", credential.key().algorithm().algorithm);
/// }
/// # Ok(())
/// # }
/// ```
pub struct PFXCredentialStore {
    entries: Vec<Entry>,
}

impl PFXCredentialStore {
    /// The store of the file `ber`, whose MAC is verified under `password` first and
    /// whose encrypted parts are opened with it.
    ///
    /// # Errors
    /// Those of [`PFX::from_ber`], [`PFX::verify_mac`], which is how a wrong password
    /// shows, [`PFX::private_key_info_out`] and [`PFX::certificate_chain_out`], and as
    /// [`PKCS12Error::PKIX`] what [`AnyPrivateKey::from_private_key_info`] reports of
    /// a key of a kind it reads that is not a valid one.
    pub fn from_ber(ber: &[u8], password: &PKCS12Password) -> Result<Self, PKCS12Error> {
        // Wiped when dropped: a file with strings in segments is written again here, a key
        // bag that is not shrouded with it.
        let mut parsed = SecretVec::new(PFX::ber_scratch_len(ber.len()));
        let pfx = PFX::from_ber(ber, &mut parsed)?;
        pfx.verify_mac(password)?;
        // The MAC has vouched for the file under the password, and each part is opened
        // once for each key: its iterations are bounded one decryption at a time.
        let decryptor = password.decryptor().with_max_total_iterations(u64::MAX);
        // Wiped when dropped: it holds each key in turn.
        let scratch_len = pfx.private_key_info_out_len().max(pfx.certificate_chain_out_len());
        let mut scratch = SecretVec::new(scratch_len);
        let names = pfx.key_friendly_names(&decryptor, &mut scratch)?;
        let mut entries = Vec::with_capacity(names.len());
        for alias in names {
            let info = pfx.private_key_info_out(&alias, &decryptor, &mut scratch)?;
            let key = match AnyPrivateKey::from_private_key_info(&info) {
                Ok(key) => Box::new(key),
                Err(PKIXError::UnsupportedKeyAlgorithm) => continue,
                Err(e) => return Err(e.into()),
            };
            let certificates = match pfx.certificate_chain_out(&alias, &decryptor, &mut scratch) {
                Ok(chain) => chain.as_bytes().to_vec(),
                Err(PKCS12Error::CertificateNotFound) => Vec::new(),
                Err(e) => return Err(e),
            };
            entries.push(Entry { alias, key, certificates });
        }
        Ok(PFXCredentialStore { entries })
    }
}

impl PFXCredentialStore {
    /// The alias of each entry, in the file's order.
    pub fn aliases(&self) -> impl Iterator<Item = &str> {
        self.entries.iter().map(|entry| entry.alias.as_str())
    }

    /// The key under `alias` as its own type, which also signs in pieces
    /// ([`AnyPrivateKey::signer`]).
    pub fn key(&self, alias: &str) -> Option<&AnyPrivateKey> {
        self.entries.iter().find(|entry| entry.alias == alias).map(|entry| &*entry.key)
    }
}

impl CredentialStore for PFXCredentialStore {
    fn for_each_alias(&self, visit: &mut dyn FnMut(&str)) -> Result<(), PKIXError> {
        self.aliases().for_each(visit);
        Ok(())
    }

    fn credential(&self, alias: &str) -> Result<Option<Credential<'_>>, PKIXError> {
        let entry = self.entries.iter().find(|entry| entry.alias == alias);
        Ok(entry.map(|entry| Credential::new(&*entry.key, &entry.certificates)))
    }
}

/// The aliases: nothing of the keys.
impl core::fmt::Debug for PFXCredentialStore {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_list().entries(self.aliases()).finish()
    }
}
