//! What a BCFKS key store derives from a password, and the work a store may ask for.
//!
//! The behaviour is that of `BcFKSKeyStoreSpi` in Bouncy Castle Java
//! (`prov/src/main/java/org/bouncycastle/jcajce/provider/keystore/bcfks`), which the
//! comments here name by its methods.

use core::cell::Cell;

use bouncycastle_core::errors::{KDFError, MACError};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_utils::secret::Secret;

use crate::PKIXError;
use crate::asn1::Config;
use crate::bcfks::PbkdMacIntegrityCheck;
use crate::operator::mac::{
    ID_HMAC_WITH_SHA3_512, ID_HMAC_WITH_SHA512, ID_PBKDF2, MIN_ITERATIONS, NamedHash, PBKDF2_params,
};
use crate::operator::oid::{ID_AES256_CCM, ID_AES256_WRAP_PAD};
use crate::operator::pbe::{
    DEFAULT_SCRYPT_MEMORY_LIMIT, ID_PBES2, ID_SCRYPT, PBES2_params, PBES2Decryptor, scrypt_params,
};
use crate::operator::{ContentVerifier, MAX_PASSWORD_LEN, PasswordDecryptor, zeroized_on_error};
use crate::pkcs12::PKCS12Password;
use crate::x509::{AlgorithmIdentifier, AlgorithmParameters};

/// The most iterations of PBKDF2 a [`BCFKSDecryptor`] makes in one derivation unless told
/// otherwise, which is the most Bouncy Castle Java reads a store with.
pub const DEFAULT_MAX_ITERATIONS: u32 = 5_000_000;

/// The most iterations a [`BCFKSDecryptor`] makes over all its derivations unless told
/// otherwise: a store's integrity check and its data take one each, and every key in it
/// another.
pub const DEFAULT_MAX_TOTAL_ITERATIONS: u64 = 64 * DEFAULT_MAX_ITERATIONS as u64;

/// What a key is derived for, which goes into the derivation after the password.
#[derive(Clone, Copy, Debug)]
pub enum Purpose {
    /// The key of the store's MAC.
    IntegrityCheck,
    /// The key the store's data is encrypted under.
    StoreEncryption,
    /// The key of a private key entry.
    PrivateKeyEncryption,
    /// The key of a secret key or password-based key entry.
    SecretKeyEncryption,
}

impl Purpose {
    const fn label(self) -> &'static str {
        match self {
            Purpose::IntegrityCheck => "INTEGRITY_CHECK",
            Purpose::StoreEncryption => "STORE_ENCRYPTION",
            Purpose::PrivateKeyEncryption => "PRIVATE_KEY_ENCRYPTION",
            Purpose::SecretKeyEncryption => "SECRET_KEY_ENCRYPTION",
        }
    }
}

/// The longest purpose, `PRIVATE_KEY_ENCRYPTION`, in UTF-16 code units.
const MAX_PURPOSE_UNITS: usize = 22;

/// Room for a password of [`MAX_PASSWORD_LEN`] UTF-16 code units and the longest purpose,
/// each with its terminator.
pub(in crate::bcfks) const KDF_INPUT_LEN: usize =
    2 * MAX_PASSWORD_LEN + 2 + 2 * MAX_PURPOSE_UNITS + 2;

/// `generateKey`'s `kdfPassword`: `PKCS12PasswordToBytes(password) ||
/// PKCS12PasswordToBytes(purpose)`, each the UTF-16 code units, high octet first, and two
/// zero octets, and for an empty password no octets at all. It is the key of the PRF, at
/// no strength, as a [`Password`](crate::operator::Password)'s octets are.
pub(in crate::bcfks) fn kdf_input(
    password: &PKCS12Password,
    purpose: Purpose,
) -> Result<KeyMaterial<KDF_INPUT_LEN>, PKIXError> {
    const { assert!(Purpose::PrivateKeyEncryption.label().len() == MAX_PURPOSE_UNITS) };
    let mut input = Secret::<[u8; KDF_INPUT_LEN]>::new();
    let mut len = 0usize;
    // The BMPString form of an empty password is its terminator alone.
    let bmp = password.bmp();
    let bmp = if bmp.len() > 2 { bmp } else { &[] };
    let label = purpose.label().as_bytes();
    // The labels are ASCII, so each octet is the low half of one code unit; the two zero
    // octets after the last are already there.
    let label_len = 2 * label.len() + 2;
    input.get_mut(..bmp.len()).ok_or(PKIXError::AlgorithmMismatch)?.copy_from_slice(bmp);
    len += bmp.len();
    for (unit, octet) in input.get_mut(len..).unwrap_or_default().chunks_mut(2).zip(label) {
        if let Some(low) = unit.get_mut(1) {
            *low = *octet;
        }
    }
    len += label_len;
    let octets = input.get(..len).ok_or(PKIXError::AlgorithmMismatch)?;
    let mut input = KeyMaterial::from_bytes_as_type(octets, KeyType::MACKey)
        .map_err(KDFError::KeyMaterialError)?;
    // A password claims no strength, whatever its length.
    let _ = input.set_security_strength(SecurityStrength::None);
    Ok(input)
}

/// Whether `kdf` is a key derivation the format has, and if so whether it is scrypt with
/// a block size that is not its parallelization parameter, and its `keyLength`:
/// `generateKey` takes PBKDF2 under HMAC with SHA-512 or SHA3-512 and scrypt, and
/// `hasLegacyScryptAlternative` is the second question.
fn legacy_scrypt_alternative(
    kdf: &AlgorithmIdentifier<'_>,
) -> Result<(bool, Option<u32>), PKIXError> {
    let Some(AlgorithmParameters::Unknown(parameters)) = &kdf.parameters else {
        return Err(PKIXError::AlgorithmMismatch);
    };
    if kdf.algorithm == ID_PBKDF2 {
        let parameters = parameters.decode_as::<PBKDF2_params<'_>>(&Config::BER)?;
        let prf = parameters.prf.as_ref().ok_or(PKIXError::AlgorithmMismatch)?;
        if prf.algorithm != ID_HMAC_WITH_SHA512 && prf.algorithm != ID_HMAC_WITH_SHA3_512 {
            return Err(PKIXError::AlgorithmMismatch);
        }
        Ok((false, parameters.key_length))
    } else if kdf.algorithm == ID_SCRYPT {
        let parameters = parameters.decode_as::<scrypt_params<'_>>(&Config::BER)?;
        let alternative = parameters.block_size != parameters.parallelization_parameter;
        Ok((alternative, parameters.key_length))
    } else {
        Err(PKIXError::AlgorithmMismatch)
    }
}

/// What opens a BCFKS key store, or one of its entries, under a password: the password, and
/// the work the store may ask of the reader.
///
/// Every key of the format is PBKDF2's under HMAC with SHA-512 or SHA3-512, or scrypt's
/// (RFC 7914), from the password and the key's purpose. A derivation is refused, before
/// anything is derived, where it would take more than
/// [`with_max_iterations`](Self::with_max_iterations) allows, scrypt counting as
/// [`PBES2Decryptor`] counts it, or where scrypt would take more memory than
/// [`with_scrypt_memory_limit`](Self::with_scrypt_memory_limit) allows or has a block size
/// above [`MAX_SCRYPT_BLOCK_SIZE`](crate::operator::pbe::MAX_SCRYPT_BLOCK_SIZE); and where
/// the derivations made so far, with it, would pass
/// [`with_max_total_iterations`](Self::with_max_total_iterations).
///
/// scrypt's working memory is allocated for each derivation, or is what
/// [`with_scrypt_memory`](Self::with_scrypt_memory) lent; without the `alloc` feature and
/// with none lent, scrypt is refused.
///
/// A store Bouncy Castle Java wrote under scrypt up to its release 1.86 was derived with
/// the block size where the parallelization parameter belongs. Where the two differ and a
/// store does not open as it is encoded, it is tried that way too, and that derivation
/// counted as it is made.
pub struct BCFKSDecryptor<'p> {
    password: &'p PKCS12Password,
    max_iterations: u32,
    scrypt_memory_limit: usize,
    scrypt_memory: Cell<Option<&'p mut [u8]>>,
    /// What is left of the iterations of all its derivations.
    total_iterations: Cell<u64>,
}

impl<'p> BCFKSDecryptor<'p> {
    /// A decryptor under `password`, the store's or an entry's, accepting up to
    /// [`DEFAULT_MAX_ITERATIONS`] in one derivation and [`DEFAULT_MAX_TOTAL_ITERATIONS`]
    /// over all of them, and giving scrypt up to [`DEFAULT_SCRYPT_MEMORY_LIMIT`].
    pub const fn new(password: &'p PKCS12Password) -> Self {
        BCFKSDecryptor {
            password,
            max_iterations: DEFAULT_MAX_ITERATIONS,
            scrypt_memory_limit: DEFAULT_SCRYPT_MEMORY_LIMIT,
            scrypt_memory: Cell::new(None),
            total_iterations: Cell::new(DEFAULT_MAX_TOTAL_ITERATIONS),
        }
    }

    /// Accepts up to `max_iterations` in one derivation.
    pub const fn with_max_iterations(mut self, max_iterations: u32) -> Self {
        self.max_iterations = max_iterations;
        self
    }

    /// Gives scrypt's `N` blocks of `128 * r` octets up to `limit` octets in one
    /// derivation, and its `p` blocks.
    pub const fn with_scrypt_memory_limit(mut self, limit: usize) -> Self {
        self.scrypt_memory_limit = limit;
        self
    }

    /// Runs scrypt in `memory` and allocates none: parameters that need more than it holds
    /// are refused, as those above the limit are. What scrypt used of it is wiped after
    /// each derivation.
    pub fn with_scrypt_memory(self, memory: &'p mut [u8]) -> Self {
        self.scrypt_memory.set(Some(memory));
        self
    }

    /// Accepts up to `max_total_iterations` over every derivation from here on: the
    /// store's MAC key and the key of its data, each twice where scrypt's older reading
    /// is tried, and the key of every entry opened with this decryptor or with one
    /// [`under`](Self::under) it.
    pub const fn with_max_total_iterations(mut self, max_total_iterations: u64) -> Self {
        self.total_iterations = Cell::new(max_total_iterations);
        self
    }

    /// Runs `derive` with a [`PBES2Decryptor`] over the key derivation input of `password`
    /// for `purpose`, at this decryptor's limits and with the memory it was lent, once `kdf` has been
    /// counted: it is refused if it is over the limit of one derivation, or of all.
    fn with_pbes2<T>(
        &self,
        password: &PKCS12Password,
        purpose: Purpose,
        legacy_scrypt: bool,
        kdf: &AlgorithmIdentifier<'_>,
        derive: impl FnOnce(&PBES2Decryptor<'_>, u64) -> Result<T, PKIXError>,
    ) -> Result<T, PKIXError> {
        let input = kdf_input(password, purpose)?;
        let mut lent = self.scrypt_memory.take();
        let result = (|| {
            let mut pbes2 = PBES2Decryptor::new_from_octets(&input)
                .with_max_iterations(self.max_iterations)
                .with_scrypt_memory_limit(self.scrypt_memory_limit);
            if legacy_scrypt {
                pbes2 = pbes2.with_scrypt_block_size_as_parallelization();
            }
            if let Some(memory) = lent.as_deref_mut() {
                pbes2 = pbes2.with_scrypt_memory(memory);
            }
            let work = pbes2.key_derivation_work(kdf)?;
            if work > u64::from(self.max_iterations) {
                return Err(PKIXError::NotAcceptedByPolicy);
            }
            let left = self.total_iterations.get().checked_sub(work);
            self.total_iterations.set(left.ok_or(PKIXError::NotAcceptedByPolicy)?);
            derive(&pbes2, work)
        })();
        self.scrypt_memory.set(lent);
        result
    }

    /// `verifyMac`: checks `check`'s MAC over `content`, under the key derived for it as
    /// the derivation is encoded and, if the MAC is not that one's and scrypt has the other
    /// reading, under that. Returns whether it was the second that verified.
    ///
    /// The MAC is HMAC with SHA-512 or SHA3-512. A key that is not of the MAC's length, 64
    /// octets, which is what the format's writers derive, and a derivation of less work
    /// than [`MIN_ITERATIONS`], are refused: the derivation is not under the MAC, and a key
    /// of another length may be the same key, as
    /// [`with_output_key_length_required`](crate::operator::mac::PasswordMACVerifierProvider::with_output_key_length_required)
    /// has it.
    pub(in crate::bcfks) fn verify_mac(
        &self,
        check: &PbkdMacIntegrityCheck<'_>,
        content: &[u8],
    ) -> Result<bool, PKIXError> {
        let id = &check.mac_algorithm.algorithm;
        if *id != ID_HMAC_WITH_SHA512 && *id != ID_HMAC_WITH_SHA3_512 {
            return Err(PKIXError::AlgorithmMismatch);
        }
        let mac = NamedHash::hmac(&check.mac_algorithm)?;
        let kdf = &check.pbkd_algorithm;
        let (alternative, key_length) = legacy_scrypt_alternative(kdf)?;
        // Before anything is derived; one that names no length is refused by the derivation.
        if key_length.is_some_and(|len| len as usize != mac.output_len()) {
            return Err(PKIXError::NotAcceptedByPolicy);
        }
        let verify = |legacy_scrypt: bool| {
            let purpose = Purpose::IntegrityCheck;
            let mut dk =
                self.with_pbes2(self.password, purpose, legacy_scrypt, kdf, |pbes2, work| {
                    if work < u64::from(MIN_ITERATIONS) {
                        return Err(PKIXError::NotAcceptedByPolicy);
                    }
                    pbes2.derive_key(kdf)
                })?;
            let mut verifier = mac.hmac_verifier(&mut dk, check.mac.as_bytes())?;
            verifier.do_update(content);
            verifier.do_verify_final()
        };
        match verify(false) {
            Ok(()) => Ok(false),
            Err(PKIXError::MAC(MACError::VerificationFailed)) if alternative => {
                // A second reading that is over a limit is reported as that, as
                // `verifyMac` lets `generateKey`'s bounds through: under the right
                // password it is not a MAC that failed.
                match verify(true) {
                    Ok(()) => Ok(true),
                    Err(PKIXError::NotAcceptedByPolicy) => Err(PKIXError::NotAcceptedByPolicy),
                    Err(_) => Err(PKIXError::MAC(MACError::VerificationFailed)),
                }
            }
            Err(e) => Err(e),
        }
    }

    /// `decryptData`: `ciphertext` under `algorithm` and `password`, or this decryptor's
    /// own password if that is `None`; `algorithm` is `id-PBES2` with AES-256 in CCM or as
    /// the key wrap with padding. It is written to the front of `out`, which is zeroized
    /// first and left so on every error. With `legacy_scrypt` the key is derived the older
    /// way; without it, that way is tried where scrypt has it and the ciphertext did not
    /// open as encoded, and the first failure is the one reported.
    pub(in crate::bcfks) fn decrypt_out(
        &self,
        password: Option<&PKCS12Password>,
        purpose: Purpose,
        legacy_scrypt: bool,
        algorithm: &AlgorithmIdentifier<'_>,
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, PKIXError> {
        let password = password.unwrap_or(self.password);
        zeroized_on_error(out, |out| {
            if algorithm.algorithm != ID_PBES2 {
                return Err(PKIXError::AlgorithmMismatch);
            }
            let Some(AlgorithmParameters::Unknown(parameters)) = &algorithm.parameters else {
                return Err(PKIXError::AlgorithmMismatch);
            };
            let parameters = parameters.decode_as::<PBES2_params<'_>>(&Config::BER)?;
            let scheme = &parameters.encryption_scheme.algorithm;
            if *scheme != ID_AES256_CCM && *scheme != ID_AES256_WRAP_PAD {
                return Err(PKIXError::AlgorithmMismatch);
            }
            let kdf = &parameters.key_derivation_func;
            let (alternative, _) = legacy_scrypt_alternative(kdf)?;
            let mut decrypt = |legacy_scrypt: bool| {
                self.with_pbes2(password, purpose, legacy_scrypt, kdf, |pbes2, _| {
                    pbes2.decrypt_out(algorithm, ciphertext, out)
                })
            };
            match decrypt(legacy_scrypt) {
                Err(first) if alternative && !legacy_scrypt => decrypt(true).map_err(|_| first),
                result => result,
            }
        })
    }
}

// It is `Send`, the memory it was lent with it; the `Cell`s keep it from being `Sync`.
const _: fn() = || {
    fn is_send<T: Send>() {}
    is_send::<BCFKSDecryptor<'static>>();
};

mod sealed {
    pub trait Sealed {}
}

/// What opens an entry of a store: a [`BCFKSDecryptor`], under its own password, or a
/// [`BCFKSEntryDecryptor`], under another.
pub trait EntryDecryptor: sealed::Sealed {
    /// `ciphertext` under `algorithm`, for `purpose`, into the front of `out`, which is
    /// zeroized first and left so on every error.
    #[doc(hidden)]
    fn decrypt_entry_out(
        &self,
        purpose: Purpose,
        algorithm: &AlgorithmIdentifier<'_>,
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, PKIXError>;
}

impl sealed::Sealed for BCFKSDecryptor<'_> {}

impl EntryDecryptor for BCFKSDecryptor<'_> {
    fn decrypt_entry_out(
        &self,
        purpose: Purpose,
        algorithm: &AlgorithmIdentifier<'_>,
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, PKIXError> {
        self.decrypt_out(None, purpose, false, algorithm, ciphertext, out)
    }
}

/// A [`BCFKSDecryptor`] under another password, an entry's: what it opens is within that
/// decryptor's limits and is counted against its total, and scrypt runs in the memory
/// it was lent. [`BCFKSDecryptor::under`] makes one.
#[derive(Clone, Copy)]
pub struct BCFKSEntryDecryptor<'d, 'p> {
    decryptor: &'d BCFKSDecryptor<'p>,
    password: &'d PKCS12Password,
}

impl<'p> BCFKSDecryptor<'p> {
    /// This decryptor under `password` in place of its own.
    pub const fn under<'d>(&'d self, password: &'d PKCS12Password) -> BCFKSEntryDecryptor<'d, 'p> {
        BCFKSEntryDecryptor { decryptor: self, password }
    }
}

impl sealed::Sealed for BCFKSEntryDecryptor<'_, '_> {}

impl EntryDecryptor for BCFKSEntryDecryptor<'_, '_> {
    fn decrypt_entry_out(
        &self,
        purpose: Purpose,
        algorithm: &AlgorithmIdentifier<'_>,
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, PKIXError> {
        self.decryptor.decrypt_out(Some(self.password), purpose, false, algorithm, ciphertext, out)
    }
}

/// The decryptor's limits: nothing of either password.
impl core::fmt::Debug for BCFKSEntryDecryptor<'_, '_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BCFKSEntryDecryptor").field("decryptor", self.decryptor).finish()
    }
}

/// The limits: nothing of the password.
impl core::fmt::Debug for BCFKSDecryptor<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BCFKSDecryptor")
            .field("max_iterations", &self.max_iterations)
            .field("scrypt_memory_limit", &self.scrypt_memory_limit)
            .field("total_iterations", &self.total_iterations.get())
            .finish_non_exhaustive()
    }
}
