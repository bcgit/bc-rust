//! BCFKS, the key store format of Bouncy Castle's FIPS providers, read: a file of private
//! keys with their certificates, secret keys and certificates, encrypted under a password
//! and protected by a MAC or a signature. No RFC defines it: the structures are those of
//! Bouncy Castle Java's `org.bouncycastle.asn1.bc`, and the behaviour that of its
//! `BcFKSKeyStoreSpi`.
//!
//! What is read:
//!
//! | | |
//! | --- | --- |
//! | Integrity | HMAC with SHA-512 or SHA3-512 under a key derived from the store's password, or a signature, ECDSA's or RSA's of PKCS #1 v1.5, with SHA-512 |
//! | Key derivation | PBKDF2 under HMAC with SHA-512 or SHA3-512, or scrypt, over the password and the key's purpose |
//! | Encryption | PBES2 with AES-256 in CCM or as the key wrap with padding, for the store's data and for each key |
//! | Entries | certificates, private keys with their certificates, secret keys and password-based keys |
//!
//! A reader here is stricter than Bouncy Castle Java's, and refuses: a store that is not
//! DER; a version other than 1; two entries with one alias; an entry of an unknown type;
//! a MAC other than the two above, or one whose key is of fewer than 20 octets or more
//! than 64 or is derived with fewer than 100 iterations; a derivation of more work or
//! memory than the [`BCFKSDecryptor`] allows, scrypt being bounded in time as well as in
//! memory (N = 2^20 with r = 8 and p = 2 is within Bouncy Castle Java's 1 GiB and over the
//! default here); and the signatures with DSA and with SHA3-512.
//!
//! # Usage Examples
//!
//! `BCFKSCredentialStore` (features `alloc` and a signature algorithm) is a store's
//! private keys and certificates as a [`CredentialStore`](crate::operator::CredentialStore),
//! and has an example. Without it, or for the other entries, a store is read in steps: its
//! integrity check, then its data, then each entry under its own password.
//!
//! ```no_run
//! use bouncycastle_pkix::bcfks::{BCFKSDecryptor, ObjectStore};
//! use bouncycastle_pkix::pkcs12::PKCS12Password;
//!
//! # fn main() -> Result<(), Box<dyn core::error::Error>> {
//! let file = std::fs::read("keys.bcfks")?;
//! let password = PKCS12Password::new("store password")?;
//! let decryptor = BCFKSDecryptor::new(&password);
//!
//! let verified = ObjectStore::from_der(&file)?.verify_mac(&decryptor)?;
//! let mut data = vec![0u8; verified.store_data_out_len()];
//! let data = verified.store_data_out(&decryptor, &mut data)?;
//! for entry in data.entries() {
//!     let entry = entry?;
//!     println!("{}: type {}", entry.identifier.as_str(), entry.entry_type);
//! }
//!
//! // A secret key, under its entry's password and within the same decryptor's limits.
//! let entry_password = PKCS12Password::new("entry password")?;
//! let entry = data.entry("aes")?.ok_or("no such entry")?;
//! let mut key = [0u8; 256];
//! let key = entry.secret_key()?.secret_key_out(&decryptor.under(&entry_password), &mut key)?;
//! println!("{} octets of {:?}", key.key_bytes.as_bytes().len(), key.key_algorithm);
//! # Ok(())
//! # }
//! ```
//!
//! A signed store is verified with [`ObjectStore::verify_signature`], under a key the
//! caller has, or `ObjectStore::verify_signature_with_certificates` (features `ecdsa` or
//! `rsa`), under the certificates the store came with once the caller has accepted them.
//! Bouncy Castle Java encrypts the data of a store it signs under the empty password.
//!
//! # Memory Usage
//!
//! Nothing allocates but `BCFKSCredentialStore` and, with the `alloc` feature, scrypt, whose
//! working memory, `128 * r * (N + p + 1)` octets, is otherwise what
//! [`BCFKSDecryptor::with_scrypt_memory`] lent. A store is decoded in place and borrows
//! from its encoding; what is decrypted goes into the caller's buffer, which need be no
//! longer than the ciphertext. Sizes on a 64-bit target:
//!
//! | Type | Bytes |
//! | --- | --- |
//! | `VerifiedObjectStore` | 328 |
//! | `ObjectStore` | 272 |
//! | `ObjectStoreData` | 216 |
//! | `ObjectData` | 80 |
//! | `BCFKSDecryptor` | 48 |
//!
//! # 🚨 Security Considerations 🚨
//!
//! * **Verify before reading.** [`ObjectStore::from_der`] verifies nothing, and what a
//!   caller decodes from its `store_data` field is neither verified nor checked: a
//!   [`VerifiedObjectStore`] is what gives the store's data, encrypted or not, and checks
//!   what it gives. A wrong password shows as a MAC that does not verify, or, where the
//!   store is under scrypt and the older reading of its parameters is over a limit, as
//!   that refusal.
//! * **A signed store is not confidential.** Bouncy Castle Java encrypts the data of a
//!   store it signs under no password, so anyone can read it, and the signature is all
//!   that vouches for it.
//! * **A signature is as good as the key it is verified with.** The certificates a signed
//!   store carries are not signed and prove nothing by being there:
//!   `verify_signature_with_certificates` asks the caller to accept them, by validating
//!   them to an anchor of its own, say.
//! * **The password is all there is.** Anyone holding the file can test guesses offline at
//!   the cost its derivations set, so a store is as strong as its password.
//! * **A store chooses the work its reader does.** The counts and scrypt's parameters are
//!   read before the integrity check can vouch for them. A [`BCFKSDecryptor`] refuses,
//!   before deriving anything, a derivation over [`DEFAULT_MAX_ITERATIONS`], scrypt
//!   memory over
//!   [`DEFAULT_SCRYPT_MEMORY_LIMIT`](crate::operator::pbe::DEFAULT_SCRYPT_MEMORY_LIMIT)
//!   and more than [`DEFAULT_MAX_TOTAL_ITERATIONS`] over all it opens, unless told other
//!   limits.
//! * **Decrypted keys are the caller's to clear.** A key comes out into the caller's
//!   buffer, which is zeroized on an error and not otherwise; the password clears its own
//!   copies when dropped.
//! * **Certificate entries are the store's account.** A certificate a store holds by
//!   itself, or beside a key, has not been validated: that is `certpath`'s to do.

mod decryptor;
mod error;
mod reader;
mod signature;
#[cfg(all(
    feature = "alloc",
    any(feature = "ecdsa", feature = "mldsa", feature = "rsa", feature = "slhdsa")
))]
mod store;
mod structures;

pub use decryptor::{
    BCFKSDecryptor, BCFKSEntryDecryptor, DEFAULT_MAX_ITERATIONS, DEFAULT_MAX_TOTAL_ITERATIONS,
    EntryDecryptor,
};
pub use error::BCFKSError;
pub use reader::{Certificates, EncryptedPbkdKeyData, VerifiedObjectStore};
#[cfg(all(
    feature = "alloc",
    any(feature = "ecdsa", feature = "mldsa", feature = "rsa", feature = "slhdsa")
))]
pub use store::BCFKSCredentialStore;
pub use structures::{
    EncryptedObjectStoreData, EncryptedPrivateKeyData, EncryptedSecretKeyData, ObjectData,
    ObjectStore, ObjectStoreData, ObjectStoreIntegrityCheck, PbkdKeyData, PbkdMacIntegrityCheck,
    SecretKeyData, SignatureCheck, StoreData, TYPE_CERTIFICATE, TYPE_PBKDF_KEY, TYPE_PRIVATE_KEY,
    TYPE_PROTECTED_PRIVATE_KEY, TYPE_PROTECTED_SECRET_KEY, TYPE_SECRET_KEY,
};
