//! A PKCS #12 file as a [`CredentialStore`].

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::RefCell;

use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_core::key_material::SecretVec;

use crate::PKIXError;
use crate::asn1::{Any, SliceReader};
use crate::operator::{AnyPrivateKey, Credential, CredentialStore, PasswordDecryptor};
use crate::pkcs12::oid::ID_CERT_BAG;
use crate::pkcs12::pfx::READ;
use crate::pkcs12::{
    BagValue, PFX, PKCS12Error, PKCS12Password, STORE_MAX_TOTAL_ITERATIONS, SafeContents,
    SafeContentsInfo,
};
use crate::x509::AlgorithmIdentifier;

/// A decryptor that opens each encrypted `SafeContents` of one file once: what a part
/// opened to is kept, wiped when this is dropped, and given again when the part is asked
/// for again. Anything else, a shrouded key, goes to `decryptor` each time.
struct OpenedOnce<'a, 'd, D> {
    decryptor: &'d D,
    /// The encrypted content of each part, where it lies in the file, and what it opened
    /// to once it has been.
    parts: Vec<(&'a [u8], RefCell<Option<SecretVec>>)>,
}

impl<'a, 'd, D: PasswordDecryptor> OpenedOnce<'a, 'd, D> {
    /// For the parts of `pfx`. One that does not decode is left for the search that
    /// reaches it to report.
    fn new(pfx: &PFX<'a>, decryptor: &'d D) -> Self {
        let mut parts = Vec::new();
        if let Ok(safes) = pfx.authenticated_safe() {
            for info in safes.iter() {
                if let Ok(SafeContentsInfo::Encrypted(encrypted)) = info
                    && let Some(content) = encrypted.encrypted_content_info.encrypted_content
                {
                    parts.push((content.as_bytes(), RefCell::new(None)));
                }
            }
        }
        OpenedOnce { decryptor, parts }
    }
}

impl<D: PasswordDecryptor> PasswordDecryptor for OpenedOnce<'_, '_, D> {
    fn decrypt_out(
        &self,
        algorithm: &AlgorithmIdentifier<'_>,
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, PKIXError> {
        // A part is known by where it is, so that two parts with the same octets are two.
        let part = self.parts.iter().find(|(part, _)| core::ptr::eq(*part, ciphertext));
        let Some((_, opened)) = part else {
            return self.decryptor.decrypt_out(algorithm, ciphertext, out);
        };
        let mut opened = opened.borrow_mut();
        if let Some(kept) = opened.as_ref()
            && let Some((to, rest)) = out.split_at_mut_checked(kept.len())
        {
            to.copy_from_slice(kept);
            rest.fill(0);
            return Ok(kept.len());
        }
        let len = self.decryptor.decrypt_out(algorithm, ciphertext, out)?;
        let plaintext = out.get(..len).ok_or(PKIXError::Cipher(
            SymmetricCipherError::GenericError("a decryptor that reported more than it was given"),
        ))?;
        let mut kept = SecretVec::new(len);
        kept.copy_from_slice(plaintext);
        *opened = Some(kept);
        Ok(len)
    }
}

struct Entry {
    alias: String,
    // Boxed: an entry that moves as the list grows would leave its keys behind.
    key: Box<AnyPrivateKey>,
    certificates: Vec<u8>,
}

/// The DER of every X.509 certificate of the file, one after another in the file's
/// order, sought where [`PFX::certificate_chain_out`] seeks them.
fn certificates_of(
    pfx: &PFX<'_>,
    decryptor: &impl PasswordDecryptor,
) -> Result<Vec<u8>, PKCS12Error> {
    fn add(safe: &SafeContents<'_>, certificates: &mut Vec<u8>) -> Result<(), PKCS12Error> {
        for bag in safe.iter() {
            let bag = bag?;
            if bag.bag_id != ID_CERT_BAG {
                continue;
            }
            let BagValue::Cert(bag) = bag.value()? else { continue };
            // A certificate of another type, or one that is not one value, is left out.
            let Ok(der) = bag.x509_certificate_der() else { continue };
            let value = SliceReader::new(der, &READ).read::<Any<'_>>();
            if value.is_ok_and(|value| !der.is_empty() && value.raw().len() == der.len()) {
                certificates.extend_from_slice(der);
            }
        }
        Ok(())
    }
    let mut certificates = Vec::new();
    for info in pfx.authenticated_safe()?.iter() {
        match info? {
            SafeContentsInfo::Plain(safe) => add(&safe, &mut certificates)?,
            SafeContentsInfo::Encrypted(encrypted) => {
                // Wiped when dropped: the part may hold keys.
                let opened = SafeContents::decrypt(&encrypted, decryptor)?;
                let mut scratch = SecretVec::new(crate::asn1::definite_len(opened.len()));
                add(&SafeContents::from_ber(&opened, &mut scratch)?, &mut certificates)?;
            }
            SafeContentsInfo::Other(_) => {}
        }
    }
    Ok(certificates)
}

/// The keys of a PKCS #12 file and their certificate chains, read into memory: a
/// [`CredentialStore`] whose aliases are the key bags' friendly names and whose keys are
/// [`AnyPrivateKey`]s.
///
/// An entry is a key bag with a friendly name, plain or shrouded, whose key is of a kind
/// [`AnyPrivateKey`] reads; a key of another kind (a key agreement key, an RSA key of
/// another size) and a key with no name are left out. A chain is what
/// [`PFX::certificate_chain_out`] finds for the key's name, and is empty if the file has
/// no certificate for it. [`certificates`](Self::certificates) gives the certificates of
/// the file, those in no key's chain among them.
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
    certificates: Vec<u8>,
}

impl PFXCredentialStore {
    /// The store of the file `ber`, whose MAC is verified under `password` first and
    /// whose encrypted parts are opened with it, each once.
    ///
    /// # Errors
    /// Those of [`PFX::from_ber`], [`PFX::verify_mac`], which is how a wrong password
    /// shows, [`PFX::private_key_info_out`] and [`PFX::certificate_chain_out`],
    /// [`PKCS12Error::ASN1`] for a certificate bag that does not decode, and as
    /// [`PKCS12Error::PKIX`] what [`AnyPrivateKey::from_private_key_info`] reports of
    /// a key of a kind it reads that is not a valid one, and
    /// [`PKIXError::NotAcceptedByPolicy`] if the parts ask for more than
    /// [`STORE_MAX_TOTAL_ITERATIONS`] between them.
    pub fn from_ber(ber: &[u8], password: &PKCS12Password) -> Result<Self, PKCS12Error> {
        Self::read(ber, password, false, None, STORE_MAX_TOTAL_ITERATIONS)
    }

    /// As [`from_ber`](Self::from_ber), with the MAC verified as
    /// [`PFX::verify_mac_allow_any_key_length`] verifies it, which has what that gives up
    /// and how `max_iterations` is counted: for a file whose PBMAC1 `keyLength`, of 20 to
    /// 256 octets, is not the output length of the MAC's hash.
    ///
    /// # Errors
    /// Those of [`from_ber`](Self::from_ber).
    pub fn from_ber_allow_any_key_length(
        ber: &[u8],
        password: &PKCS12Password,
        max_iterations: u32,
    ) -> Result<Self, PKCS12Error> {
        Self::read(ber, password, false, Some(max_iterations), STORE_MAX_TOTAL_ITERATIONS)
    }

    /// As [`from_ber`](Self::from_ber), making up to `max_total_iterations` over the
    /// parts in place of [`STORE_MAX_TOTAL_ITERATIONS`]: for a file of more keys, or of
    /// higher counts, than that allows.
    ///
    /// # Errors
    /// Those of [`from_ber`](Self::from_ber).
    pub fn from_ber_with_max_total_iterations(
        ber: &[u8],
        password: &PKCS12Password,
        max_total_iterations: u64,
    ) -> Result<Self, PKCS12Error> {
        Self::read(ber, password, false, None, max_total_iterations)
    }

    /// As [`from_ber`](Self::from_ber), for a file that may have no MAC, which is optional
    /// (RFC 7292 Section 4): one it has is verified, and with none nothing vouches for
    /// the contents, which are then as trusted as where the file came from: a file whose
    /// MAC has been cut off is one with none.
    ///
    /// # Errors
    /// Those of [`from_ber`](Self::from_ber) but [`PKCS12Error::NoMAC`], and
    /// [`PKIXError::NotAcceptedByPolicy`] if the parts of a file with no MAC ask for more
    /// than [`DEFAULT_MAX_TOTAL_ITERATIONS`](crate::pkcs12::DEFAULT_MAX_TOTAL_ITERATIONS)
    /// between them.
    pub fn from_ber_allow_no_mac(
        ber: &[u8],
        password: &PKCS12Password,
    ) -> Result<Self, PKCS12Error> {
        Self::read(ber, password, true, None, STORE_MAX_TOTAL_ITERATIONS)
    }

    fn read(
        ber: &[u8],
        password: &PKCS12Password,
        allow_no_mac: bool,
        any_key_length: Option<u32>,
        max_total_iterations: u64,
    ) -> Result<Self, PKCS12Error> {
        // Wiped when dropped: a file with strings in segments is written again here, a key
        // bag that is not shrouded with it.
        let mut parsed = SecretVec::new(PFX::ber_scratch_len(ber.len()));
        let pfx = PFX::from_ber(ber, &mut parsed)?;
        let mut decryptor = password.decryptor();
        if pfx.has_mac() || !allow_no_mac {
            // The limit on the MAC's own iterations, where a key of any length is taken.
            match any_key_length {
                Some(max) => pfx.verify_mac_allow_any_key_length(password, max)?,
                None => pfx.verify_mac(password)?,
            }
            // The MAC has vouched for the file under the password.
            decryptor = decryptor.with_max_total_iterations(max_total_iterations);
        }
        // Each search below asks for the parts it looks in, once for each key.
        let decryptor = OpenedOnce::new(&pfx, &decryptor);
        // Wiped when dropped: it holds each key in turn.
        let scratch_len = pfx.private_key_info_out_len().max(pfx.certificate_chain_out_len());
        let mut scratch = SecretVec::new(scratch_len);
        let names = pfx.key_friendly_names(&decryptor, &mut scratch)?;
        let mut entries = Vec::with_capacity(names.len());
        for alias in names {
            let info = pfx.private_key_info_out(&alias, &decryptor, &mut scratch)?;
            let key = match AnyPrivateKey::from_private_key_info_boxed(&info) {
                Ok(key) => key,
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
        let certificates = certificates_of(&pfx, &decryptor)?;
        Ok(PFXCredentialStore { entries, certificates })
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

    /// What each `certBag` of type `x509Certificate` holds, in the file's order, whether
    /// or not it is in a key's chain, and twice if the file has it twice: the bags of
    /// each `SafeContents` that is plain or opened by the password, those of one nested
    /// in a bag left out, as the keys' are. What a bag holds is one value, as the file
    /// has it, and is not read as a certificate here.
    pub fn certificates(&self) -> impl Iterator<Item = &[u8]> {
        let mut rest = self.certificates.as_slice();
        core::iter::from_fn(move || {
            let value = SliceReader::new(rest, &READ).read::<Any<'_>>().ok()?;
            let (der, after) = rest.split_at_checked(value.raw().len())?;
            rest = after;
            (!der.is_empty()).then_some(der)
        })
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A decryptor that reports more than it was given.
    struct Overlong;

    impl PasswordDecryptor for Overlong {
        fn decrypt_out(
            &self,
            _: &AlgorithmIdentifier<'_>,
            _: &[u8],
            out: &mut [u8],
        ) -> Result<usize, PKIXError> {
            Ok(out.len() + 1)
        }
    }

    /// A length past the buffer is an error, and nothing is kept for it.
    #[test]
    fn a_length_past_the_buffer_is_refused() {
        let part = [0u8; 16];
        let opened = OpenedOnce {
            decryptor: &Overlong,
            parts: alloc::vec![(&part[..], RefCell::new(None))],
        };
        let algorithm = AlgorithmIdentifier::new(crate::pkcs12::oid::ID_CERT_BAG);
        let refused = opened.decrypt_out(&algorithm, &part, &mut [0u8; 16]);
        assert_eq!(
            refused,
            Err(PKIXError::Cipher(SymmetricCipherError::GenericError(
                "a decryptor that reported more than it was given"
            )))
        );
        assert!(opened.parts[0].1.borrow().is_none());
    }
}
