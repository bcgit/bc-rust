//! PKCS #12 (RFC 7292), the personal information exchange syntax: a file of private keys,
//! certificates and CRLs, encrypted and authenticated under a password, with the PBMAC1
//! integrity protection of RFC 9879.
//!
//! What is served is password integrity mode with password privacy:
//!
//! | | Written | Read |
//! | --- | --- | --- |
//! | Encryption | PBES2 as [`PBES2Encryptor`] or [`PBES2ScryptEncryptor`] makes it: PBKDF2 under HMAC with SHA-2 or SHA3-512, or scrypt, and AES in CBC, or for a key in CCM or as the key wrap with padding | the same, PBKDF2 under HMAC with SHA-1, and `pbeWithSHAAnd3-KeyTripleDES-CBC` |
//! | MAC | PBMAC1 ([`PKCS12_PBMAC1`]), or HMAC with SHA-224, SHA-256, SHA-384, SHA-512 or SHA3-512 keyed as RFC 7292 Appendix B has it ([`PKCS12_MAC`]) | the same, and the second with SHA-1 |
//!
//! RC2, RC4 and two-key triple-DES are not served, nor the public-key modes
//! (`authSafe` as signed-data, a `SafeContents` in enveloped-data). A file is read as BER,
//! which is what RFC 7292 Section 4 has it be, and written as DER.
//!
//! # Usage Examples
//!
//! A file is built from the inside out: [`SafeContentsBuilder`] makes each `SafeContents`
//! from its bags, and [`PFXBuilder`] puts them, encrypted or not, under a MAC. Here the
//! key is encrypted in its own bag and the certificate's `SafeContents` is encrypted
//! whole, which is the layout most writers use:
//!
//! ```
//! use bouncycastle_digest::sha2::SHA256;
//! use bouncycastle_pkix::operator::pbe::PBES2Encryptor;
//! use bouncycastle_pkix::pkcs::PrivateKeyInfo;
//! use bouncycastle_pkix::pkcs12::{
//!     BagAttributes, BagValue, PFX, PFXBuilder, PKCS12Password, PKCS12_PBMAC1, SafeContents,
//!     SafeContentsBuilder, SafeContentsInfo,
//! };
//! use bouncycastle_pkix::x509::AlgorithmIdentifier;
//! use bouncycastle_pkix::x509::oid::ID_ML_DSA_65;
//! use bouncycastle_rng::DefaultRNG;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let mut rng = DefaultRNG::default();
//! let password = PKCS12Password::new("correct horse battery staple")?;
//! let iterations = 10_000;
//! // An ML-DSA-65 key as its seed (RFC 9881 Section 6), and a stand-in for the DER of
//! // its certificate. Salts come from an RNG, one for each derivation.
//! let private_key = [&[0x80, 0x20][..], &[0x55; 32][..]].concat();
//! let key = PrivateKeyInfo::new(AlgorithmIdentifier::new(ID_ML_DSA_65), &private_key);
//! let certificate_der = [0x30, 0x03, 0x02, 0x01, 0x00];
//! let (key_salt, cert_salt, mac_salt) = ([1u8; 16], [2u8; 16], [3u8; 16]);
//! let attributes = BagAttributes::none().with_friendly_name("signer").with_local_key_id(&[1]);
//!
//! let (mut key_params, mut keys) = ([0u8; 128], [0u8; 512]);
//! let encryptor = PBES2Encryptor::<SHA256, 32>::new(
//!     password.as_utf8(), &key_salt, iterations, &mut rng, &mut key_params)?;
//! let keys = SafeContentsBuilder::new(&mut keys)
//!     .with_shrouded_key(&key, encryptor, &attributes)
//!     .finish()?;
//!
//! let (mut cert_params, mut certs) = ([0u8; 128], [0u8; 512]);
//! let encryptor = PBES2Encryptor::<SHA256, 32>::new(
//!     password.as_utf8(), &cert_salt, iterations, &mut rng, &mut cert_params)?;
//! let certs = SafeContentsBuilder::new(&mut certs)
//!     .with_certificate(&certificate_der, &attributes)
//!     .finish()?;
//!
//! let (mut mac_params, mut scratch, mut file) = ([0u8; 128], [0u8; 1024], [0u8; 1024]);
//! let mac = PKCS12_PBMAC1::<SHA256>::new(&password, &mac_salt, iterations, &mut mac_params)?;
//! let len = PFXBuilder::new(&mut scratch)
//!     .with_encrypted_safe_contents(certs, encryptor)
//!     .with_safe_contents(keys)
//!     .finish_out(mac, &mut file)?;
//!
//! // Reading: the MAC before anything else, then each SafeContents and its bags.
//! let pfx = PFX::from_ber(&file[..len], &mut [])?;
//! pfx.verify_mac(&password)?;
//! let decryptor = password.decryptor();
//! let mut found = None;
//! for info in pfx.authenticated_safe()?.iter() {
//!     let mut opened = [0u8; 512];
//!     let safe = match info? {
//!         SafeContentsInfo::Plain(safe) => safe,
//!         SafeContentsInfo::Encrypted(encrypted) => {
//!             let len = SafeContents::decrypt_out(&encrypted, &decryptor, &mut opened)?;
//!             SafeContents::from_ber(&opened[..len], &mut [])?
//!         }
//!         SafeContentsInfo::Other(_) => continue,
//!     };
//!     for bag in safe.iter() {
//!         let bag = bag?;
//!         if let BagValue::ShroudedKey(encrypted) = bag.value()? {
//!             let mut out = [0u8; 256];
//!             let len = encrypted.decrypt_out(&decryptor, &mut out)?;
//!             let key = PrivateKeyInfo::from_der(&out[..len])?;
//!             found = Some(key.private_key.as_bytes().to_vec());
//!         }
//!     }
//! }
//! assert_eq!(found.as_deref(), Some(&private_key[..]));
//! # Ok(())
//! # }
//! ```
//!
//! `examples/pkcs12_mldsa.rs` is the same with a generated key and its certificate. With
//! the `alloc` feature the builders take a `Vec` for their scratch (`new_vec_backed`) and
//! `PFXBuilder::finish` returns one.
//!
//! With `alloc`, `PFXCredentialStoreBuilder` writes that layout from keys, chains and
//! certificates under their aliases, and `PFXCredentialStore`, which needs `alloc` and one
//! of `ecdsa`, `mldsa`, `rsa` and `slhdsa`, reads it back (`examples/pkcs12_store.rs`).
//!
//! # Memory Usage
//!
//! Nothing allocates unless a `Vec`-backed builder, `PFXBuilder::finish`,
//! `PFXCredentialStore` or `PFXCredentialStoreBuilder` is used. Sizes on a 64-bit target:
//!
//! | Type | Bytes |
//! | --- | --- |
//! | `PKCS12Password` | 408 |
//! | `PFX` | 248 |
//! | `SafeBag` | 168 |
//! | `SafeContentsBuilder`, `PFXBuilder` | 72 |
//!
//! A file is decoded in place and borrows from its encoding, unless it has a string in
//! segments, when it is first written again into the scratch [`PFX::from_ber`] is given,
//! of [`PFX::ber_scratch_len`] octets, about five times its length; what is decrypted goes into
//! the caller's buffer, which need be no longer than the ciphertext. A builder's scratch
//! holds what it has been given, and for a shrouded key the key's encoding again while it
//! is encrypted. The derivation of Appendix B uses about a kilobyte of stack.
//!
//! # 🚨 Security Considerations 🚨
//!
//! * **Verify the MAC first.** [`PFX::from_ber`] verifies nothing, and the encryption is
//!   CBC, which gives no integrity: what a file's bags decrypt to is only as trustworthy as
//!   [`PFX::verify_mac`] has shown the file to be. A file with no MAC, or one in a mode
//!   not served, is refused there. `PFXCredentialStore::from_ber_allow_no_mac` opens a
//!   file with none, which a file whose MAC has been cut off is too.
//! * **The password is all there is.** Anyone holding the file can test guesses offline at
//!   the cost its iteration counts set, so a file is as strong as its password. Write
//!   salts from an RNG and as many iterations as its readers will bear; the calculators
//!   and the PBES2 encryptor refuse fewer than
//!   [`MIN_ITERATIONS`](crate::operator::mac::MIN_ITERATIONS).
//! * **Under `fips`, a file is written under 14 octets or more.** Where `bouncycastle-digest`
//!   is built with its `fips` feature, [`PKCS12_MAC`], [`PKCS12_PBMAC1`] and the PBES2
//!   encryptors refuse a password of fewer than 14 octets of UTF-8 (`PKIXError::KDF`, in
//!   [`PKCS12Error::PKIX`]); [`PFX::verify_mac`] and the decryptor take one of any length.
//!   The derivation of Appendix B is not an approved algorithm in any build.
//! * **A file chooses the work its reader does.** The counts are the file's own: the
//!   reader refuses one above
//!   [`DEFAULT_MAX_ITERATIONS`](crate::operator::mac::DEFAULT_MAX_ITERATIONS) unless told
//!   another limit ([`PFX::verify_mac_with_max_iterations`],
//!   [`PKCS12Decryptor::with_max_iterations`]), and a decryptor refuses to go past
//!   [`DEFAULT_MAX_TOTAL_ITERATIONS`] over all it opens
//!   ([`PKCS12Decryptor::with_max_total_iterations`]), since a file may have any number
//!   of encrypted parts.
//! * **PBMAC1's parameters are not under the MAC.** A `keyLength` that is not the output
//!   length of the MAC's hash is refused, since a changed one may give the same HMAC key;
//!   [`PFX::verify_mac_allow_any_key_length`] reads a file from a writer that chose
//!   another length.
//! * **What is read for older files is weaker than what is written.** HMAC with SHA-1,
//!   in the MAC and in PBKDF2, and triple-DES are accepted from a file and never written.
//!   Certificates and attributes outside an encrypted `SafeContents`, and every bag's type and attributes
//!   in a plain one, are readable by anyone.
//! * **Decrypted keys are the caller's to clear.** A key comes out into the caller's
//!   buffer, and [`SafeContentsBuilder::with_key`] leaves one in its scratch;
//!   [`PKCS12Password`] clears its own copies when dropped.
//!
//! [`PBES2Encryptor`]: crate::operator::pbe::PBES2Encryptor
//! [`PBES2ScryptEncryptor`]: crate::operator::pbe::PBES2ScryptEncryptor

mod create;
mod error;
mod kdf;
pub mod oid;
mod password;
mod pfx;
#[cfg(all(
    feature = "alloc",
    any(feature = "ecdsa", feature = "mldsa", feature = "rsa", feature = "slhdsa")
))]
mod store;
#[cfg(feature = "alloc")]
mod store_builder;

pub use crate::operator::MAX_PASSWORD_LEN;
pub use create::{
    BagAttributes, PFX_MACCalculator, PFXBuilder, PKCS12_MAC, PKCS12_PBMAC1, SafeContentsBuilder,
};
pub use error::PKCS12Error;
pub use kdf::{MAX_SALT_LEN, pkcs_12PbeParams};
pub use password::PKCS12Password;
pub use pfx::{
    AuthenticatedSafe, BagValue, CRLBag, CertBag, CertificateChain, DEFAULT_MAX_TOTAL_ITERATIONS,
    DigestInfo, MacData, PFX, PKCS12Decryptor, STORE_MAX_TOTAL_ITERATIONS, SafeBag, SafeContents,
    SafeContentsInfo, SecretBag,
};
#[cfg(all(
    feature = "alloc",
    any(feature = "ecdsa", feature = "mldsa", feature = "rsa", feature = "slhdsa")
))]
pub use store::PFXCredentialStore;
#[cfg(feature = "alloc")]
pub use store_builder::{DEFAULT_STORE_ITERATIONS, PFXCredentialStoreBuilder};
