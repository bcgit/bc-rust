//! A PKCS #12 file from its entries, private keys with their chains and certificates on
//! their own: the writer of what `PFXCredentialStore` reads.

use alloc::string::String;
use alloc::vec::Vec;

use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_core::key_material::SecretVec;
use bouncycastle_core::traits::{RNG, RNGExt};
use bouncycastle_digest::sha2::SHA256;

use crate::PKIXError;
use crate::asn1::OID;
use crate::operator::mac::{DEFAULT_MAX_ITERATIONS, params_scratch_len};
use crate::operator::pbe::PBES2Encryptor;
use crate::pkcs::PrivateKeyInfo;
use crate::pkcs12::{
    BagAttributes, PFXBuilder, PKCS12_MAC, PKCS12_PBMAC1, PKCS12Error, PKCS12Password,
    SafeContentsBuilder,
};
use crate::x509::Certificate;
use crate::x509::oid::ANY_EXTENDED_KEY_USAGE;

/// The iterations a [`PFXCredentialStoreBuilder`] derives each key with unless told
/// otherwise: Bouncy Castle Java's `DEFAULT_STORE_IT_COUNT` for its PKCS #12 key stores.
pub const DEFAULT_STORE_ITERATIONS: u32 = 300_000;

/// The length of the salt of each derivation.
const SALT_LEN: usize = 16;
const PARAMS_LEN: usize = params_scratch_len(SALT_LEN);
/// The length of a `SafeContents` of no bags, which is what a scratch for one must hold
/// at the least.
const EMPTY_SAFE_CONTENTS_LEN: usize = 2;

struct Entry {
    alias: String,
    /// A private key's DER `PrivateKeyInfo`; a certificate entry has none.
    key: Option<SecretVec>,
    /// A key's chain, its own certificate first, or the one certificate of an entry
    /// without a key.
    certificates: Vec<Vec<u8>>,
}

/// A certificate as it goes into the file: its DER, and the attributes of its bag.
struct CertificateBag<'e> {
    der: &'e [u8],
    alias: Option<&'e str>,
    local_key_id: Option<[u8; 20]>,
    /// The purposes of the trusted-key-usage attribute, none for a bag without it.
    trusted_key_usage: Vec<OID<'e>>,
}

impl CertificateBag<'_> {
    fn attributes(&self) -> BagAttributes<'_> {
        let attributes = attributes(self.alias, self.local_key_id.as_ref());
        if self.trusted_key_usage.is_empty() {
            attributes
        } else {
            attributes.with_trusted_key_usage(&self.trusted_key_usage)
        }
    }
}

fn attributes<'b>(alias: Option<&'b str>, local_key_id: Option<&'b [u8; 20]>) -> BagAttributes<'b> {
    let mut attributes = BagAttributes::none();
    if let Some(alias) = alias {
        attributes = attributes.with_friendly_name(alias);
    }
    if let Some(id) = local_key_id {
        attributes = attributes.with_local_key_id(id);
    }
    attributes
}

/// The purposes a certificate on its own is trusted for, as Bouncy Castle Java's
/// `PKCS12KeyStoreSpi.createSafeBag` gives them: those of its extKeyUsage extension, or
/// `anyExtendedKeyUsage` for a certificate without one.
fn trusted_key_usage(certificate_der: &[u8]) -> Result<Vec<OID<'_>>, PKCS12Error> {
    let certificate = Certificate::from_der(certificate_der)?;
    let usage = match certificate.extensions() {
        Some(extensions) => extensions.extended_key_usage()?,
        None => None,
    };
    match usage {
        Some(usage) => Ok(usage.iter().collect::<Result<_, _>>()?),
        None => Ok(alloc::vec![ANY_EXTENDED_KEY_USAGE]),
    }
}

/// The `localKeyId` a key and its certificate share: the certificate's subject key
/// identifier by RFC 5280 Section 4.2.1.2's method (1), which is what Bouncy Castle Java's
/// `PKCS12KeyStoreSpi` gives them.
fn local_key_id(certificate_der: &[u8]) -> Result<[u8; 20], PKCS12Error> {
    let certificate = Certificate::from_der(certificate_der)?;
    Ok(certificate.subject_public_key_info().key_identifier())
}

/// Builds a PKCS #12 file (RFC 7292) from private keys with their certificate chains and
/// certificates on their own, each under an alias: what `PFXCredentialStore` reads, and,
/// bag for bag, what Bouncy Castle Java's PKCS12 `KeyStore` writes for a key entry and a
/// certificate entry. The first step that fails is reported by [`finish`](Self::finish),
/// and the steps after it do nothing.
///
/// Each key is encrypted in a `pkcs8ShroudedKeyBag` and the certificates are in one
/// encrypted `SafeContents`, all under PBES2 with PBKDF2 under HMAC with SHA-256 and
/// AES-256 in CBC, and the file is under PBMAC1 with HMAC with SHA-256 (RFC 9879), or
/// after [`with_pkcs12_mac`](Self::with_pkcs12_mac) the MAC of RFC 7292 Appendix B. Each
/// derivation has a salt of 16 octets from the RNG and
/// [`DEFAULT_STORE_ITERATIONS`] iterations, or those of
/// [`with_iterations`](Self::with_iterations).
///
/// A key's bag and its certificate's have the alias as `friendlyName` and, as
/// `localKeyId`, the certificate's subject key identifier (RFC 5280 Section 4.2.1.2,
/// method (1)). A certificate on its own has its alias and Oracle's trusted-key-usage
/// attribute, with the purposes of its extKeyUsage extension or `anyExtendedKeyUsage`:
/// without it the JDK's own PKCS12 key store does not list the certificate. The rest of
/// a chain has no attributes, and a certificate the file already has is written once.
/// The certificates come before the keys, where Bouncy Castle Java has the keys first.
///
/// Two aliases are one if their characters' lowercase forms ([`char::to_lowercase`], and
/// the final sigma as the sigma) are the same, and the second is refused. That is at
/// least as coarse as a Java key store's rule, Bouncy Castle's for the letters `A` to `Z`
/// and the JDK's for every letter, under which such a store keeps one entry of a pair; it
/// also refuses some pairs such a store keeps apart. `PFXCredentialStore` reads an alias
/// as it is written.
///
/// The builder keeps a copy of each key until it is dropped, wiped then, as is what a key
/// is encoded in while it is encrypted. A key that encrypts a bag is derived as the bag is
/// written and dropped with it.
///
/// ```
/// # #[cfg(all(feature = "ecdsa", feature = "std"))] {
/// use bouncycastle_core::traits::KeyPairGenerator;
/// use bouncycastle_digest::sha2::SHA256;
/// use bouncycastle_ec::P256;
/// use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
/// use bouncycastle_pkix::asn1::Int;
/// use bouncycastle_pkix::operator::{CredentialStore, KeySigner};
/// use bouncycastle_pkix::pkcs::algorithms::ExportablePrivateKey;
/// use bouncycastle_pkix::pkcs12::{PFXCredentialStore, PFXCredentialStoreBuilder, PKCS12Password};
/// use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
/// use bouncycastle_pkix::x509::{CertificateBuilder, NameBuilder, Time, Validity};
/// use bouncycastle_rng::DefaultRNG;
///
/// let mut rng = DefaultRNG::default();
/// let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
/// let (mut name, mut spki, mut info) = (Vec::new(), Vec::new(), [0u8; 256]);
/// let name = NameBuilder::new_vec_backed(&mut name).with_common_name("server").finish();
/// let year = |year| Time::new(year, 1, 1, 0, 0, 0).unwrap();
/// let spki = pk.to_spki_vec_backed(&mut spki).unwrap();
/// let serial = Int::new(&[1]).unwrap();
/// let validity = Validity::new(year(2026), year(2036));
/// let certificate = CertificateBuilder::self_signed(serial, name.unwrap(), validity, spki)
///     .sign(KeySigner::new(&sk, &mut rng).unwrap())
///     .unwrap();
/// let key = sk.to_private_key_info(&mut info).unwrap();
///
/// let password = PKCS12Password::new("correct horse battery staple").unwrap();
/// let file = PFXCredentialStoreBuilder::new(&password, &mut rng)
///     .with_iterations(10_000)
///     .with_private_key("server", &key, &[&certificate])
///     .finish()
///     .unwrap();
///
/// let store = PFXCredentialStore::from_ber(&file, &password).unwrap();
/// assert_eq!(store.aliases().collect::<Vec<_>>(), ["server"]);
/// assert_eq!(store.certificates().collect::<Vec<_>>(), [&certificate[..]]);
/// # }
/// ```
pub struct PFXCredentialStoreBuilder<'a> {
    password: &'a PKCS12Password,
    rng: &'a mut dyn RNG,
    iterations: u32,
    pkcs12_mac: bool,
    entries: Vec<Entry>,
    error: Option<PKCS12Error>,
}

/// The iterations, the MAC and the aliases: no key, and not the password.
impl core::fmt::Debug for PFXCredentialStoreBuilder<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PFXCredentialStoreBuilder")
            .field("iterations", &self.iterations)
            .field("pkcs12_mac", &self.pkcs12_mac)
            .field("aliases", &self.entries.iter().map(|e| e.alias.as_str()).collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

impl<'a> PFXCredentialStoreBuilder<'a> {
    /// No entries yet, in a file to be protected under `password` with salts and IVs from
    /// `rng`.
    pub fn new(password: &'a PKCS12Password, rng: &'a mut dyn RNG) -> Self {
        PFXCredentialStoreBuilder {
            password,
            rng,
            iterations: DEFAULT_STORE_ITERATIONS,
            pkcs12_mac: false,
            entries: Vec::new(),
            error: None,
        }
    }

    /// Derives every key of the file with `iterations`, the MAC's among them but for the
    /// MAC of [`with_pkcs12_mac`](Self::with_pkcs12_mac), which is made with twice as
    /// many. [`finish`](Self::finish) refuses a count below
    /// [`MIN_ITERATIONS`](crate::operator::mac::MIN_ITERATIONS), and one that it, or that
    /// MAC at twice it, puts above [`DEFAULT_MAX_ITERATIONS`], which a reader here does
    /// not derive unless told to.
    pub const fn with_iterations(mut self, iterations: u32) -> Self {
        self.iterations = iterations;
        self
    }

    /// Protects the file with HMAC with SHA-256 keyed as RFC 7292 Appendix B has it
    /// ([`PKCS12_MAC`]) where PBMAC1 is the default, for a reader that has no PBMAC1. Its
    /// key is derived with twice the iterations of the others, as Bouncy Castle Java
    /// derives it: an iteration of that derivation is one hash, where PBKDF2's is two.
    pub const fn with_pkcs12_mac(mut self) -> Self {
        self.pkcs12_mac = true;
        self
    }

    /// With the private key `key` under `alias`, and with `certificates`, each the DER of
    /// an X.509 certificate: the key's own first, then its issuer's, and so on. Whether
    /// the first is the key's is not checked.
    ///
    /// The build reports [`PKCS12Error::InvalidForCreation`] for no certificates, which a
    /// Java `KeyStore` does not take either, and for an alias another entry has, case
    /// aside.
    pub fn with_private_key(
        self,
        alias: &str,
        key: &PrivateKeyInfo<'_>,
        certificates: &[&[u8]],
    ) -> Self {
        self.step(|builder| {
            if certificates.is_empty() {
                return Err(PKCS12Error::InvalidForCreation("a private key with no certificate"));
            }
            let mut der = SecretVec::new(key.encoded_len()?);
            key.encode_out(&mut der)?;
            builder.add(alias, Some(der), certificates)
        })
    }

    /// With the certificate `certificate_der`, the DER of an X.509 certificate, under
    /// `alias`: one that is not a key's, which a Java `KeyStore` holds as a certificate it
    /// trusts (`setCertificateEntry`).
    ///
    /// The build reports [`PKCS12Error::InvalidForCreation`] for an alias another entry
    /// has, case aside.
    pub fn with_certificate(self, alias: &str, certificate_der: &[u8]) -> Self {
        self.step(|builder| builder.add(alias, None, &[certificate_der]))
    }

    fn step(mut self, step: impl FnOnce(&mut Self) -> Result<(), PKCS12Error>) -> Self {
        if self.error.is_none()
            && let Err(e) = step(&mut self)
        {
            self.error = Some(e);
        }
        self
    }

    fn add(
        &mut self,
        alias: &str,
        key: Option<SecretVec>,
        certificates: &[&[u8]],
    ) -> Result<(), PKCS12Error> {
        fn folded(alias: &str) -> impl Iterator<Item = char> + '_ {
            // Java lowercases a capital sigma that ends a word to the final sigma.
            alias
                .chars()
                .flat_map(char::to_lowercase)
                .map(|c| if c == '\u{3C2}' { '\u{3C3}' } else { c })
        }
        if self.entries.iter().any(|entry| folded(&entry.alias).eq(folded(alias))) {
            return Err(PKCS12Error::InvalidForCreation("an alias another entry has"));
        }
        for certificate in certificates {
            Certificate::from_der(certificate)?;
        }
        let certificates = certificates.iter().map(|certificate| certificate.to_vec()).collect();
        self.entries.push(Entry { alias: alias.into(), key, certificates });
        Ok(())
    }

    /// A PBES2 encryptor under the password with a salt and an IV of its own, its
    /// parameters in `params`.
    fn encryptor<'s>(
        &mut self,
        params: &'s mut [u8],
    ) -> Result<PBES2Encryptor<'s, SHA256, 32>, PKCS12Error> {
        let salt = Self::salt(self.rng)?;
        Ok(PBES2Encryptor::new(self.password.as_utf8(), &salt, self.iterations, self.rng, params)?)
    }

    fn salt(rng: &mut dyn RNG) -> Result<[u8; SALT_LEN], PKCS12Error> {
        let mut salt = [0u8; SALT_LEN];
        rng.next_bytes_exact_out(&mut salt)
            .map_err(|e| PKIXError::Cipher(SymmetricCipherError::RNGError(e)))?;
        Ok(salt)
    }

    /// The certificates in the order Bouncy Castle Java writes them: each key's own, then
    /// those on their own, then what is left of the chains.
    fn certificate_bags(&self) -> Result<Vec<CertificateBag<'_>>, PKCS12Error> {
        let mut bags = Vec::new();
        let keyed = |with_key: bool| {
            self.entries.iter().filter(move |entry| entry.key.is_some() == with_key)
        };
        for entry in keyed(true).chain(keyed(false)) {
            let der = entry.certificates.first().map(Vec::as_slice).unwrap_or_default();
            let (local_key_id, trusted_key_usage) = match entry.key {
                Some(_) => (Some(local_key_id(der)?), Vec::new()),
                None => (None, trusted_key_usage(der)?),
            };
            let alias = Some(entry.alias.as_str());
            bags.push(CertificateBag { der, alias, local_key_id, trusted_key_usage });
        }
        for der in keyed(true).flat_map(|entry| entry.certificates.iter().skip(1)) {
            if !bags.iter().any(|bag| bag.der == der.as_slice()) {
                bags.push(CertificateBag {
                    der,
                    alias: None,
                    local_key_id: None,
                    trusted_key_usage: Vec::new(),
                });
            }
        }
        Ok(bags)
    }

    /// The DER `PFX`: the certificates' `SafeContents`, encrypted, then the keys', each key
    /// encrypted in its bag, under the MAC.
    ///
    /// # Errors
    /// The first step's that failed: [`PKCS12Error::InvalidForCreation`] as the steps say,
    /// and for an alias that is empty, not a BMPString or has U+0000 in it, and
    /// [`PKCS12Error::ASN1`] for a certificate that is not the DER of one. Then
    /// [`PKCS12Error::InvalidForCreation`] for more iterations than a reader takes
    /// ([`with_iterations`](Self::with_iterations)), and those of the encryptors and the
    /// MAC calculator, [`PKCS12Error::InvalidForCreation`] or [`PKCS12Error::PKIX`], for
    /// too few iterations, a password the build refuses to protect under (the module
    /// docs) or an RNG that fails.
    pub fn finish(mut self) -> Result<Vec<u8>, PKCS12Error> {
        if let Some(e) = self.error.take() {
            return Err(e);
        }
        // Bouncy Castle Java's `2 * storeItCount` for the MAC of Appendix B.
        let mac_iterations =
            if self.pkcs12_mac { self.iterations.saturating_mul(2) } else { self.iterations };
        if mac_iterations > DEFAULT_MAX_ITERATIONS {
            return Err(PKCS12Error::InvalidForCreation(
                "a derivation of more work than a reader takes",
            ));
        }

        let bags = self.certificate_bags()?;
        let mut certificates_len = 0usize;
        for bag in &bags {
            let len = SafeContentsBuilder::certificate_scratch_len(bag.der, &bag.attributes())?;
            certificates_len = certificates_len.saturating_add(len);
        }
        let mut certificates = SecretVec::new(certificates_len.max(EMPTY_SAFE_CONTENTS_LEN));
        let mut builder = SafeContentsBuilder::new(&mut certificates);
        for bag in &bags {
            builder = builder.with_certificate(bag.der, &bag.attributes());
        }
        let certificates = builder.finish()?;
        let ids: Vec<[u8; 20]> = bags.iter().filter_map(|bag| bag.local_key_id).collect();
        drop(bags);

        // The keys' scratch is sized before any key is derived: an encryptor holds its
        // key, and is made as its bag is written and dropped there.
        let mut keys_len = 0usize;
        for ((alias, der), id) in self.keys().zip(&ids) {
            let room = PBES2Encryptor::<SHA256, 32>::private_key_encrypt_out_len(
                &[0u8; SALT_LEN],
                self.iterations,
                der.len(),
            )?;
            let attributes = attributes(Some(alias), Some(id));
            let len = SafeContentsBuilder::bag_scratch_len(room, &attributes)?;
            keys_len = keys_len.saturating_add(len);
        }
        // Wiped when dropped: each key is encoded in it while it is encrypted.
        let mut keys = SecretVec::new(keys_len.max(EMPTY_SAFE_CONTENTS_LEN));
        let mut builder = SafeContentsBuilder::new(&mut keys);
        let mut params = [0u8; PARAMS_LEN];
        let entries =
            self.entries.iter().filter_map(|entry| Some((&entry.alias, entry.key.as_ref()?)));
        for ((alias, der), id) in entries.zip(&ids) {
            let salt = Self::salt(self.rng)?;
            let encryptor = PBES2Encryptor::<SHA256, 32>::new(
                self.password.as_utf8(),
                &salt,
                self.iterations,
                self.rng,
                &mut params,
            )?;
            let key = PrivateKeyInfo::from_der(der)?;
            builder =
                builder.with_shrouded_key(&key, encryptor, &attributes(Some(alias), Some(id)));
        }
        let keys = builder.finish()?;

        let (mut certificate_params, mut mac_params) = ([0u8; PARAMS_LEN], [0u8; PARAMS_LEN]);
        let encryptor = self.encryptor(&mut certificate_params)?;
        let salt = Self::salt(self.rng)?;
        let mut scratch = Vec::new();
        let builder = PFXBuilder::new_vec_backed(&mut scratch)
            .with_encrypted_safe_contents(certificates, encryptor)
            .with_safe_contents(keys);
        if self.pkcs12_mac {
            builder.finish(PKCS12_MAC::<SHA256>::new(self.password, &salt, mac_iterations)?)
        } else {
            builder.finish(PKCS12_PBMAC1::<SHA256>::new(
                self.password, &salt, mac_iterations, &mut mac_params,
            )?)
        }
    }

    /// The alias and the DER `PrivateKeyInfo` of each entry with a key, in their order.
    fn keys(&self) -> impl Iterator<Item = (&str, &[u8])> {
        self.entries.iter().filter_map(|entry| Some((entry.alias.as_str(), &**entry.key.as_ref()?)))
    }
}
