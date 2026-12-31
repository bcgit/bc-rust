//! Writing a BCFKS key store: its entries, each key encrypted under its entry's password
//! as it is added, then the store's data under the store's password and the MAC or the
//! signature over that.
//!
//! The behaviour is that of `BcFKSKeyStoreSpi` in Bouncy Castle Java
//! (`prov/src/main/java/org/bouncycastle/jcajce/provider/keystore/bcfks`, commit
//! c8f80caabc), which the comments here name by its methods and lines.

use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait};
use bouncycastle_core::traits::RNG;
use bouncycastle_digest::scrypt::ScryptParams;
use bouncycastle_digest::sha2::SHA512;
use bouncycastle_digest::sha3::SHA3_512;

use crate::PKIXError;
use crate::asn1::codec::Identifier;
use crate::asn1::{
    Config, Encode, Error as Asn1Error, ErrorKind, GeneralizedTime, OID, OctetString, SliceReader,
    Tag, UTF8String, Writer, encode_to_slice, header_len,
};
use crate::bcfks::decryptor::{KDF_INPUT_LEN, Purpose, kdf_input};
use crate::bcfks::reader::alias_comparisons;
use crate::bcfks::{
    BCFKSError, DEFAULT_MAX_ITERATIONS, EncryptedSecretKeyData, ObjectData, PbkdKeyData,
    PbkdMacIntegrityCheck, SecretKeyData, TYPE_CERTIFICATE, TYPE_PBKDF_KEY, TYPE_PRIVATE_KEY,
    TYPE_PROTECTED_PRIVATE_KEY, TYPE_PROTECTED_SECRET_KEY, TYPE_SECRET_KEY,
};
use crate::operator::mac::{
    ID_HMAC_WITH_SHA3_512, ID_HMAC_WITH_SHA512, ID_PBKDF2, MAX_MAC_LEN, NamedHash, PBKDF2_params,
    PBKDF2Salt, admit_protecting_password, creation_iterations, hmac_identifier, identifier_in,
    params_scratch_len, pbkdf2_key_from_octets,
};
use crate::operator::pbe::{
    DEFAULT_SCRYPT_MEMORY_LIMIT, ID_SCRYPT, PBES2Encryptor, PBES2ScryptEncryptor,
    scrypt_creation_key, scrypt_params, scrypt_work,
};
use crate::operator::{ContentSigner, PasswordEncryptor};
use crate::pkcs::{EncryptedPrivateKeyInfo, PrivateKeyInfo};
use crate::pkcs12::PKCS12Password;
use crate::scratch::Scratch;
use crate::x509::oid::{ECDSA_WITH_SHA512, SHA512_WITH_RSA_ENCRYPTION};
use crate::x509::{AlgorithmIdentifier, Certificate};

/// The iterations of PBKDF2 a store's keys and its entries' are derived with unless told
/// otherwise: Bouncy Castle Java's `DEFAULT_STORE_IT_COUNT`.
pub const DEFAULT_STORE_ITERATIONS: u32 = 50 * 1024;

/// The length of the salt of each derivation unless told otherwise, and the longest: 64
/// octets, which is what Bouncy Castle Java draws for an entry's key and for a store it
/// was given no configuration for.
pub const STORE_SALT_LEN: usize = 64;

/// The length of the key a store's MAC is under: `engineStore` derives it at `512 / 8`.
const MAC_KEY_LEN: usize = 64;

/// Room for the parameters of any derivation or encryption here.
const PARAMS_LEN: usize = params_scratch_len(STORE_SALT_LEN);

/// The room left before a store's content for its outermost header.
const STORE_GAP: usize = 8;

/// What a store's data comes to beside its entries, at most: the version, the integrity
/// algorithm, the two dates and the headers.
const STORE_DATA_ROOM: usize = 128;

/// What the encryption of a store's data and its integrity check come to beside the data
/// and a signature's value and certificates, at most.
const STORE_ROOM: usize = 640;

const SEQUENCE: Identifier = Identifier { tag: Tag::SEQUENCE, constructed: true };
const OCTET_STRING: Identifier = Identifier { tag: Tag::OCTET_STRING, constructed: false };
const BIT_STRING: Identifier = Identifier { tag: Tag::BIT_STRING, constructed: false };
const EXPLICIT_0: Identifier = Identifier { tag: Tag::context(0), constructed: true };

fn too_small(required: usize) -> BCFKSError {
    BCFKSError::ASN1(Asn1Error::new(ErrorKind::InsufficientSize { required }, 0))
}

/// A header and the content it is over.
fn with_header(tag: Tag, constructed: bool, content_len: usize) -> usize {
    header_len(tag, constructed, content_len).saturating_add(content_len)
}

fn rng_failed() -> BCFKSError {
    PKIXError::Cipher(SymmetricCipherError::GenericError("the RNG failed")).into()
}

/// A salt of `len` octets from `rng`, at the front of what is returned. An RNG that fills
/// fewer has failed: the rest of the salt would be zeros.
fn drawn_salt(rng: &mut dyn RNG, len: usize) -> Result<[u8; STORE_SALT_LEN], BCFKSError> {
    let mut salt = [0u8; STORE_SALT_LEN];
    let drawn =
        salt.get_mut(..len).ok_or(BCFKSError::InvalidForCreation("a salt of this length"))?;
    if rng.next_bytes_out(drawn).map_err(|_| rng_failed())? != len {
        return Err(rng_failed());
    }
    Ok(salt)
}

/// The encoded length of `certificates` one after another, each of which must be the DER
/// of a certificate.
fn certificates_len(certificates: &[&[u8]]) -> Result<usize, BCFKSError> {
    let mut len = 0usize;
    for der in certificates {
        Certificate::from_der(der)?;
        len = len.saturating_add(der.len());
    }
    Ok(len)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Prf {
    SHA512,
    SHA3_512,
}

impl Prf {
    const fn hmac_id(self) -> OID<'static> {
        match self {
            Prf::SHA512 => ID_HMAC_WITH_SHA512,
            Prf::SHA3_512 => ID_HMAC_WITH_SHA3_512,
        }
    }

    const fn named(self) -> NamedHash {
        match self {
            Prf::SHA512 => NamedHash::SHA512,
            Prf::SHA3_512 => NamedHash::SHA3_512,
        }
    }
}

#[derive(Clone, Copy)]
enum Function {
    PBKDF2 { prf: Prf, iterations: u32 },
    Scrypt(ScryptParams),
}

impl Function {
    /// Refuses what a reader at its defaults, here or in Bouncy Castle Java, would not
    /// derive: `validateIterationCount` and `validateScryptParams`, and the time this
    /// reader counts scrypt as. The least work is the operators' to refuse.
    fn check(self) -> Result<(), BCFKSError> {
        let within = match self {
            Function::PBKDF2 { iterations, .. } => iterations <= DEFAULT_MAX_ITERATIONS,
            Function::Scrypt(params) => {
                let (log2_n, r, p) = (u32::from(params.log2_n()), params.r(), params.p());
                let block = 128 * u128::from(r);
                let limit = DEFAULT_SCRYPT_MEMORY_LIMIT as u128;
                let n = 1u128.checked_shl(log2_n).unwrap_or(u128::MAX);
                scrypt_work(log2_n, r, p) <= u64::from(DEFAULT_MAX_ITERATIONS)
                    && n.saturating_mul(block) <= limit
                    && u128::from(p).saturating_mul(block) <= limit
            }
        };
        if within {
            Ok(())
        } else {
            Err(BCFKSError::InvalidForCreation("a derivation of more work than a reader takes"))
        }
    }

    /// `generatePkbdAlgorithmIdentifier`: the `KeyDerivationFunc` of this function with
    /// `salt` and a key of `key_len` octets, its parameters in `params`.
    fn identifier<'p>(
        self,
        salt: &[u8],
        key_len: usize,
        params: &'p mut [u8],
    ) -> Result<AlgorithmIdentifier<'p>, PKIXError> {
        match self {
            Function::PBKDF2 { prf, iterations } => {
                let parameters = PBKDF2_params {
                    salt: PBKDF2Salt::Specified(OctetString::new(salt)),
                    iteration_count: iterations,
                    key_length: Some(key_len as u32),
                    prf: Some(hmac_identifier(prf.hmac_id())),
                };
                identifier_in(ID_PBKDF2, &parameters, params)
            }
            Function::Scrypt(scrypt) => {
                let parameters = scrypt_params {
                    salt: OctetString::new(salt),
                    cost_parameter: 1u64 << scrypt.log2_n(),
                    block_size: scrypt.r(),
                    parallelization_parameter: scrypt.p(),
                    key_length: Some(key_len as u32),
                };
                identifier_in(ID_SCRYPT, &parameters, params)
            }
        }
    }

    /// The key of the store's MAC from `input`, a password with its purpose.
    fn mac_key(
        self,
        input: &dyn KeyMaterialTrait,
        salt: &[u8],
        scrypt_memory: Option<&mut [u8]>,
    ) -> Result<KeyMaterial<MAX_MAC_LEN>, PKIXError> {
        match self {
            Function::PBKDF2 { prf, iterations } => {
                let count = creation_iterations(iterations)?;
                match prf {
                    Prf::SHA512 => {
                        pbkdf2_key_from_octets::<SHA512>(input, salt, count, MAC_KEY_LEN)
                    }
                    Prf::SHA3_512 => {
                        pbkdf2_key_from_octets::<SHA3_512>(input, salt, count, MAC_KEY_LEN)
                    }
                }
            }
            Function::Scrypt(params) => {
                scrypt_creation_key(input, salt, params, scrypt_memory, MAC_KEY_LEN)
            }
        }
    }

    /// A PBES2 encryptor with AES-256, in CCM or with `key_wrap` as the key wrap with
    /// padding, keyed from `input`, a password with its purpose.
    fn encryptor<'s>(
        self,
        input: &dyn KeyMaterialTrait,
        salt: &[u8],
        scrypt_memory: Option<&mut [u8]>,
        key_wrap: bool,
        rng: &mut dyn RNG,
        params: &'s mut [u8],
    ) -> Result<Encryptor<'s>, PKIXError> {
        Ok(match self {
            Function::PBKDF2 { prf: Prf::SHA512, iterations } => Encryptor::SHA512(
                PBES2Encryptor::new_from_octets(input, salt, iterations, key_wrap, rng, params)?,
            ),
            Function::PBKDF2 { prf: Prf::SHA3_512, iterations } => Encryptor::SHA3_512(
                PBES2Encryptor::new_from_octets(input, salt, iterations, key_wrap, rng, params)?,
            ),
            Function::Scrypt(scrypt) => Encryptor::Scrypt(PBES2ScryptEncryptor::new_from_octets(
                input, salt, scrypt, scrypt_memory, key_wrap, rng, params,
            )?),
        })
    }
}

/// The PBES2 encryptor of a store's data or of one entry.
enum Encryptor<'s> {
    SHA512(PBES2Encryptor<'s, SHA512, 32>),
    SHA3_512(PBES2Encryptor<'s, SHA3_512, 32>),
    Scrypt(PBES2ScryptEncryptor<'s, 32>),
}

impl<'s> PasswordEncryptor<'s> for Encryptor<'s> {
    fn algorithm_identifier(&self) -> AlgorithmIdentifier<'s> {
        match self {
            Encryptor::SHA512(encryptor) => encryptor.algorithm_identifier(),
            Encryptor::SHA3_512(encryptor) => encryptor.algorithm_identifier(),
            Encryptor::Scrypt(encryptor) => encryptor.algorithm_identifier(),
        }
    }

    fn encrypted_len(&self, plaintext_len: usize) -> usize {
        match self {
            Encryptor::SHA512(encryptor) => encryptor.encrypted_len(plaintext_len),
            Encryptor::SHA3_512(encryptor) => encryptor.encrypted_len(plaintext_len),
            Encryptor::Scrypt(encryptor) => encryptor.encrypted_len(plaintext_len),
        }
    }

    fn encrypt_out(self, plaintext: &[u8], out: &mut [u8]) -> Result<usize, PKIXError> {
        match self {
            Encryptor::SHA512(encryptor) => encryptor.encrypt_out(plaintext, out),
            Encryptor::SHA3_512(encryptor) => encryptor.encrypt_out(plaintext, out),
            Encryptor::Scrypt(encryptor) => encryptor.encrypt_out(plaintext, out),
        }
    }
}

/// The length of `SEQUENCE { algorithm AlgorithmIdentifier, encrypted OCTET STRING }` over
/// a plaintext of `plain_len` octets under `encryptor`: an `EncryptedPrivateKeyInfo`, an
/// `EncryptedSecretKeyData` or an `EncryptedObjectStoreData`.
fn encrypted_len(encryptor: &Encryptor<'_>, plain_len: usize) -> Result<usize, BCFKSError> {
    let encrypted = encryptor.encrypted_len(plain_len);
    let content = Encode::encoded_len(&encryptor.algorithm_identifier())?
        .saturating_add(with_header(Tag::OCTET_STRING, false, encrypted));
    Ok(with_header(Tag::SEQUENCE, true, content))
}

/// Writes that structure to the front of `out` over the `plain_len` octets `plain`
/// writes, and returns its length, [`encrypted_len`]. `out` is zeroized first, and is the
/// working space the plaintext is laid out in, after the result, so it must be longer than
/// the result by `plain_len`; that part is zeroized again before returning.
fn encrypt_out(
    encryptor: Encryptor<'_>,
    plain_len: usize,
    plain: impl FnOnce(&mut [u8]) -> Result<(), BCFKSError>,
    out: &mut [u8],
) -> Result<usize, BCFKSError> {
    out.fill(0);
    let total = encrypted_len(&encryptor, plain_len)?;
    let encrypted = encryptor.encrypted_len(plain_len);
    let required = total.saturating_add(plain_len);
    let (front, work) = out.split_at_mut_checked(total).ok_or_else(|| too_small(required))?;
    let work = work.get_mut(..plain_len).ok_or_else(|| too_small(required))?;
    let header = {
        let mut writer = Writer::new(&mut *front);
        let algorithm = encryptor.algorithm_identifier();
        let content = Encode::encoded_len(&algorithm)?.saturating_add(with_header(
            Tag::OCTET_STRING,
            false,
            encrypted,
        ));
        writer.write_header(SEQUENCE, content as u64)?;
        writer.write(&algorithm)?;
        writer.write_header(OCTET_STRING, encrypted as u64)?;
        writer.position()
    };
    let result = match plain(&mut *work) {
        Ok(()) => encryptor
            .encrypt_out(work, front.get_mut(header..).unwrap_or_default())
            .map_err(BCFKSError::from),
        Err(e) => Err(e),
    };
    work.fill(0);
    if result? != encrypted {
        return Err(BCFKSError::InvalidForCreation("a ciphertext of another length"));
    }
    Ok(total)
}

/// How a store's keys are derived from its password and what MAC it is under, which are
/// what Bouncy Castle Java's `BCFKSLoadStoreParameter` configures.
///
/// [`new`](Self::new) is what Bouncy Castle Java writes when it is given no parameter
/// (`load(null, null)`, then `store(stream, password)`): PBKDF2 under HMAC with SHA-512 at
/// [`DEFAULT_STORE_ITERATIONS`], salts of [`STORE_SALT_LEN`] octets and HMAC with SHA-512.
/// A `BCFKSLoadStoreParameter` it builds with no more than a password has 16384
/// iterations, which is `new().with_pbkdf2_iterations(16384)` here.
pub struct BCFKSProtection<'m> {
    function: Function,
    salt_len: usize,
    mac: Prf,
    scrypt_memory: Option<&'m mut [u8]>,
}

impl<'m> BCFKSProtection<'m> {
    /// Bouncy Castle Java's defaults.
    pub const fn new() -> Self {
        BCFKSProtection {
            function: Function::PBKDF2 { prf: Prf::SHA512, iterations: DEFAULT_STORE_ITERATIONS },
            salt_len: STORE_SALT_LEN,
            mac: Prf::SHA512,
            scrypt_memory: None,
        }
    }

    /// Derives with PBKDF2 under HMAC with SHA-512 at `iterations`, which a build refuses
    /// below [`MIN_ITERATIONS`](crate::operator::mac::MIN_ITERATIONS) or above
    /// [`DEFAULT_MAX_ITERATIONS`].
    pub const fn with_pbkdf2_iterations(mut self, iterations: u32) -> Self {
        self.function = Function::PBKDF2 { prf: Prf::SHA512, iterations };
        self
    }

    /// Derives with PBKDF2 under HMAC with SHA3-512 at `iterations`, as
    /// [`with_pbkdf2_iterations`](Self::with_pbkdf2_iterations) does with SHA-512.
    pub const fn with_pbkdf2_sha3_512_iterations(mut self, iterations: u32) -> Self {
        self.function = Function::PBKDF2 { prf: Prf::SHA3_512, iterations };
        self
    }

    /// Derives with scrypt (RFC 7914) under `params`, which are written and derived with as
    /// they are. A build refuses parameters this module's reader counts as less work than
    /// [`MIN_ITERATIONS`](crate::operator::mac::MIN_ITERATIONS) or more than
    /// [`DEFAULT_MAX_ITERATIONS`], or whose memory is over
    /// [`DEFAULT_SCRYPT_MEMORY_LIMIT`].
    ///
    /// scrypt's working memory, [`ScryptParams::work_len`] octets, is allocated for each of
    /// the store's derivations, or is what [`with_scrypt_memory`](Self::with_scrypt_memory)
    /// lent; without the `alloc` feature and with none lent, the build refuses.
    pub const fn with_scrypt(mut self, params: ScryptParams) -> Self {
        self.function = Function::Scrypt(params);
        self
    }

    /// Runs scrypt in `memory` and allocates none. What scrypt used of it is wiped after
    /// each derivation.
    pub fn with_scrypt_memory(mut self, memory: &'m mut [u8]) -> Self {
        self.scrypt_memory = Some(memory);
        self
    }

    /// Draws salts of `salt_len` octets, which a build refuses at zero or above
    /// [`STORE_SALT_LEN`].
    pub const fn with_salt_len(mut self, salt_len: usize) -> Self {
        self.salt_len = salt_len;
        self
    }

    /// Protects the store with HMAC with SHA3-512. A signed store has no MAC.
    pub const fn with_hmac_sha3_512(mut self) -> Self {
        self.mac = Prf::SHA3_512;
        self
    }
}

impl Default for BCFKSProtection<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl core::fmt::Debug for BCFKSProtection<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut debug = f.debug_struct("BCFKSProtection");
        match self.function {
            Function::PBKDF2 { prf, iterations } => {
                debug.field("pbkdf2", &prf).field("iterations", &iterations)
            }
            Function::Scrypt(params) => debug
                .field("scrypt_log2_n", &params.log2_n())
                .field("scrypt_r", &params.r())
                .field("scrypt_p", &params.p()),
        };
        debug.field("salt_len", &self.salt_len).field("mac", &self.mac).finish_non_exhaustive()
    }
}

/// The signer of a store that has a MAC, which is never called.
enum NoSigner {}

impl ContentSigner for NoSigner {
    fn algorithm_identifier(&self) -> AlgorithmIdentifier<'static> {
        match *self {}
    }

    fn max_signature_value_len(&self) -> usize {
        match *self {}
    }

    fn do_update(&mut self, _: &[u8]) {
        match *self {}
    }

    fn do_final_out(self, _: &mut [u8]) -> Result<usize, PKIXError> {
        match self {}
    }

    fn digest_algorithm_identifier(&self) -> Result<AlgorithmIdentifier<'static>, PKIXError> {
        match *self {}
    }

    fn content_digest_out(
        &self,
        _: &[u8],
        _: &mut [u8; crate::operator::MAX_DIGEST_LEN],
    ) -> Result<usize, PKIXError> {
        match *self {}
    }
}

/// Builds a BCFKS key store an entry at a time, in one scratch buffer that holds the
/// entries as they are in the store: a key is encrypted as it is added. The first step
/// that fails is reported by the build, and the steps after it do nothing.
///
/// What is written is what Bouncy Castle Java's `BCFKS` key store writes and what this
/// module reads: version 1, the store's data encrypted, its entries in the order they
/// were added. Each key is encrypted as Java encrypts it, by PBES2 with AES-256 under
/// PBKDF2 with HMAC over SHA-512, a salt of [`STORE_SALT_LEN`] octets and
/// [`DEFAULT_STORE_ITERATIONS`], whatever the store's own derivation is. The cipher is
/// CCM with a nonce of 12 octets and a tag of 8, for the entries and the store alike, or
/// after [`with_key_wrap`](Self::with_key_wrap) the key wrap with padding.
///
/// A fixed scratch must hold the entries and, while a key is added, its encoding beside
/// them; a failed build leaves it zeroized. No key is left in it: an entry holds its key
/// encrypted, and the working copy is zeroized as the step ends. An entry's date is the
/// one the builder was made with, or the last given to [`with_date`](Self::with_date);
/// the store's creation date is the first of those and its last-modified date the one
/// current at the build, as Java has them. Comments are not written, as Java writes none.
pub struct BCFKSBuilder<'s> {
    scratch: Scratch<'s>,
    /// The octets of `scratch` written, the entries from its start.
    len: usize,
    entries: usize,
    creation_date: GeneralizedTime,
    date: GeneralizedTime,
    key_wrap: bool,
    entry_iterations: u32,
    error: Option<BCFKSError>,
}

impl<'s> BCFKSBuilder<'s> {
    /// No entries yet, to be encoded into `scratch`, in a store created at `date`.
    pub fn new(scratch: &'s mut [u8], date: GeneralizedTime) -> Self {
        Self::over(Scratch::Fixed(scratch), date)
    }

    /// As [`new`](Self::new), into a `Vec` that is lengthened as the entries need: an
    /// empty one will do. What it held is overwritten.
    #[cfg(feature = "alloc")]
    pub fn new_vec_backed(scratch: &'s mut alloc::vec::Vec<u8>, date: GeneralizedTime) -> Self {
        Self::over(Scratch::Growing(scratch), date)
    }

    fn over(scratch: Scratch<'s>, date: GeneralizedTime) -> Self {
        BCFKSBuilder {
            scratch,
            len: 0,
            entries: 0,
            creation_date: date.clone(),
            date,
            key_wrap: false,
            entry_iterations: DEFAULT_STORE_ITERATIONS,
            error: None,
        }
    }

    /// Encrypts the keys added from here on, and the store's data, with AES-256 as the key
    /// wrap with padding (RFC 5649) where CCM is the default: Java's
    /// `EncryptionAlgorithm.AES256_KWP`.
    pub const fn with_key_wrap(mut self) -> Self {
        self.key_wrap = true;
        self
    }

    /// Encrypts the keys added from here on, and the store's data, with AES-256 in CCM
    /// again, after [`with_key_wrap`](Self::with_key_wrap). In Java an entry keeps the
    /// cipher of the store as it was when the entry was set, so a store may hold both.
    pub const fn with_ccm(mut self) -> Self {
        self.key_wrap = false;
        self
    }

    /// Derives the key of each entry added from here on with `iterations` of PBKDF2, which
    /// a build refuses below [`MIN_ITERATIONS`](crate::operator::mac::MIN_ITERATIONS) or
    /// above [`DEFAULT_MAX_ITERATIONS`]: Java's `org.bouncycastle.bcfks.store_it_count`.
    pub const fn with_entry_iterations(mut self, iterations: u32) -> Self {
        self.entry_iterations = iterations;
        self
    }

    /// Dates the entries added from here on `date`, as created and as last modified, and
    /// with them the store's last modification.
    pub fn with_date(mut self, date: GeneralizedTime) -> Self {
        self.date = date;
        self
    }

    /// One step: `add` writes an entry after those there and returns its length.
    fn step(mut self, add: impl FnOnce(&mut Self) -> Result<usize, BCFKSError>) -> Self {
        if self.error.is_none() {
            match add(&mut self) {
                Ok(written) => {
                    self.len = self.len.saturating_add(written);
                    self.entries = self.entries.saturating_add(1);
                }
                Err(e) => {
                    self.scratch.get_mut(self.len..).unwrap_or_default().fill(0);
                    self.error = Some(e);
                }
            }
        }
        self
    }

    /// Refuses `alias` if an entry has it: the reader refuses a store with such a pair,
    /// where Java's `entries.put` would replace the first.
    fn check_alias(&self, alias: &str) -> Result<(), BCFKSError> {
        let mut entries =
            SliceReader::new(self.scratch.get(..self.len).unwrap_or_default(), &Config::DER);
        while !entries.is_empty() {
            if entries.read::<ObjectData<'_>>()?.identifier.as_str() == alias {
                return Err(BCFKSError::DuplicateAlias);
            }
        }
        Ok(())
    }

    /// Writes the `ObjectData` of `alias` after the entries there, with the `data_len`
    /// octets `data` writes to the front of the slice it is given, which is `work_len`
    /// octets longer for it to work in and must be left zeroized past the data. Returns
    /// the entry's length.
    fn write_entry(
        &mut self,
        alias: &str,
        entry_type: u32,
        data_len: usize,
        work_len: usize,
        data: impl FnOnce(&mut [u8]) -> Result<(), BCFKSError>,
    ) -> Result<usize, BCFKSError> {
        let identifier = UTF8String::new(alias);
        let content = Encode::encoded_len(&entry_type)?
            .saturating_add(Encode::encoded_len(&identifier)?)
            .saturating_add(Encode::encoded_len(&self.date)?.saturating_mul(2))
            .saturating_add(with_header(Tag::OCTET_STRING, false, data_len));
        let total = with_header(Tag::SEQUENCE, true, content);
        let needed = total.saturating_add(work_len);
        self.scratch.reserve(self.len, needed);
        let required = self.len.saturating_add(needed);
        let out = self
            .scratch
            .get_mut(self.len..)
            .and_then(|out| out.get_mut(..needed))
            .ok_or_else(|| too_small(required))?;
        let header = {
            let mut writer = Writer::new(&mut *out);
            writer.write_header(SEQUENCE, content as u64)?;
            writer.write(&entry_type)?;
            writer.write(&identifier)?;
            writer.write(&self.date)?;
            writer.write(&self.date)?;
            writer.write_header(OCTET_STRING, data_len as u64)?;
            writer.position()
        };
        data(out.get_mut(header..).unwrap_or_default())?;
        Ok(total)
    }

    /// `engineSetKeyEntry`'s encryptor of an entry for `purpose` under `password`:
    /// `generatePkbdAlgorithmIdentifier(id_PBKDF2, 256 / 8)` and the store's cipher. The
    /// password is asked for first, then the salt is drawn.
    fn entry_encryptor<'p>(
        &self,
        password: &PKCS12Password,
        purpose: Purpose,
        rng: &mut dyn RNG,
        params: &'p mut [u8],
    ) -> Result<Encryptor<'p>, BCFKSError> {
        admit_protecting_password(password.as_utf8())?;
        let function = Function::PBKDF2 { prf: Prf::SHA512, iterations: self.entry_iterations };
        function.check()?;
        let salt = drawn_salt(rng, STORE_SALT_LEN)?;
        let input: KeyMaterial<KDF_INPUT_LEN> = kdf_input(password, purpose)?;
        Ok(function.encryptor(&input, &salt, None, self.key_wrap, rng, params)?)
    }

    /// An entry of `entry_type` whose data is `value` encrypted under `password`, for
    /// `PRIVATE_KEY_ENCRYPTION` and followed by `certificates` if it is given any, and
    /// otherwise for `SECRET_KEY_ENCRYPTION`.
    fn encrypted_entry(
        &mut self,
        alias: &str,
        entry_type: u32,
        value: &impl Encode,
        certificates: Option<&[&[u8]]>,
        password: &PKCS12Password,
        rng: &mut dyn RNG,
    ) -> Result<usize, BCFKSError> {
        self.check_alias(alias)?;
        let chain_len = match certificates {
            Some(certificates) => Some(with_header(Tag::SEQUENCE, true, chain_len(certificates)?)),
            None => None,
        };
        let purpose = match certificates {
            Some(_) => Purpose::PrivateKeyEncryption,
            None => Purpose::SecretKeyEncryption,
        };
        let mut params = [0u8; PARAMS_LEN];
        let encryptor = self.entry_encryptor(password, purpose, rng, &mut params)?;
        let plain_len = Encode::encoded_len(value)?;
        let key_len = encrypted_len(&encryptor, plain_len)?;
        // A private key's data is the encrypted key and its certificates in a SEQUENCE;
        // a secret key's is the encrypted key alone.
        let content = key_len.saturating_add(chain_len.unwrap_or(0));
        let data_len = match chain_len {
            Some(_) => with_header(Tag::SEQUENCE, true, content),
            None => key_len,
        };
        self.write_entry(alias, entry_type, data_len, plain_len, |out| {
            let at = match chain_len {
                Some(_) => {
                    let mut writer = Writer::new(&mut *out);
                    writer.write_header(SEQUENCE, content as u64)?;
                    writer.position()
                }
                None => 0,
            };
            let out = out.get_mut(at..).unwrap_or_default();
            let plain = |plain: &mut [u8]| Ok(encode_to_slice(value, plain).map(|_| ())?);
            encrypt_out(encryptor, plain_len, plain, out)?;
            match certificates {
                Some(certificates) => {
                    write_chain(certificates, out.get_mut(key_len..).unwrap_or_default())
                }
                None => Ok(()),
            }
        })
    }

    /// With the certificate `certificate_der`, the DER of an X.509 certificate, under
    /// `alias`: an entry a Java `KeyStore` holds as a certificate it trusts
    /// (`engineSetCertificateEntry`). It is not encrypted but as the store's data is.
    pub fn with_certificate(self, alias: &str, certificate_der: &[u8]) -> Self {
        self.step(|builder| {
            builder.check_alias(alias)?;
            let len = certificates_len(&[certificate_der])?;
            builder.write_entry(alias, TYPE_CERTIFICATE, len, 0, |out| {
                out.get_mut(..len).ok_or_else(|| too_small(len))?.copy_from_slice(certificate_der);
                Ok(())
            })
        })
    }

    /// With the private key `key` under `alias`, encrypted under `password` for
    /// `PRIVATE_KEY_ENCRYPTION` with a salt and, in CCM, a nonce from `rng`, and with
    /// `certificates`, each the DER of an X.509 certificate: the key's own first, then its
    /// issuer's, and so on, kept in that order (`engineSetKeyEntry` of a `PrivateKey`).
    /// The scratch needs room for the key's encoding beside the entry.
    ///
    /// The build reports [`BCFKSError::InvalidForCreation`] for no certificates, which a
    /// Java `KeyStore` does not take either.
    pub fn with_private_key(
        self,
        alias: &str,
        key: &PrivateKeyInfo<'_>,
        certificates: &[&[u8]],
        password: &PKCS12Password,
        rng: &mut dyn RNG,
    ) -> Self {
        self.step(|builder| {
            let certificates = Some(certificates);
            builder.encrypted_entry(alias, TYPE_PRIVATE_KEY, key, certificates, password, rng)
        })
    }

    /// With a private key that is already encrypted, as it is, under `alias` with its
    /// `certificates`, as [`with_private_key`](Self::with_private_key) has them
    /// (`engineSetKeyEntry` of an encoded key). Whether a reader can open it is `key`'s
    /// to say: this module's reads one encrypted as the format encrypts its own.
    pub fn with_protected_private_key(
        self,
        alias: &str,
        key: &EncryptedPrivateKeyInfo<'_>,
        certificates: &[&[u8]],
    ) -> Self {
        self.step(|builder| {
            builder.check_alias(alias)?;
            let chain_len = with_header(Tag::SEQUENCE, true, chain_len(certificates)?);
            let content = Encode::encoded_len(key)?.saturating_add(chain_len);
            let len = with_header(Tag::SEQUENCE, true, content);
            builder.write_entry(alias, TYPE_PROTECTED_PRIVATE_KEY, len, 0, |out| {
                let mut writer = Writer::new(&mut *out);
                writer.write_header(SEQUENCE, content as u64)?;
                writer.write(key)?;
                let at = writer.position();
                write_chain(certificates, out.get_mut(at..).unwrap_or_default())
            })
        })
    }

    /// With the secret key `key` under `alias`, encrypted under `password` for
    /// `SECRET_KEY_ENCRYPTION` as [`with_private_key`](Self::with_private_key) encrypts
    /// its key (`engineSetKeyEntry` of a `SecretKey`). Java names an AES key of any length
    /// by NIST's `aes` arc, `2.16.840.1.101.3.4.1`, and reads back only the algorithms it
    /// has a name for.
    pub fn with_secret_key(
        self,
        alias: &str,
        key: &SecretKeyData<'_>,
        password: &PKCS12Password,
        rng: &mut dyn RNG,
    ) -> Self {
        self.step(|builder| {
            builder.encrypted_entry(alias, TYPE_SECRET_KEY, key, None, password, rng)
        })
    }

    /// With a secret key that is already encrypted, as it is, under `alias`
    /// (`engineSetKeyEntry` of an encoded key with no certificates).
    pub fn with_protected_secret_key(self, alias: &str, key: &EncryptedSecretKeyData<'_>) -> Self {
        self.step(|builder| {
            builder.check_alias(alias)?;
            let len = Encode::encoded_len(key)?;
            builder.write_entry(alias, TYPE_PROTECTED_SECRET_KEY, len, 0, |out| {
                Ok(encode_to_slice(key, out).map(|_| ())?)
            })
        })
    }

    /// With the password-based key `key` under `alias`, encrypted as
    /// [`with_secret_key`](Self::with_secret_key) encrypts its key (`engineSetKeyEntry` of
    /// a `PBEKey`).
    pub fn with_pbkd_key(
        self,
        alias: &str,
        key: &PbkdKeyData<'_>,
        password: &PKCS12Password,
        rng: &mut dyn RNG,
    ) -> Self {
        self.step(|builder| {
            builder.encrypted_entry(alias, TYPE_PBKDF_KEY, key, None, password, rng)
        })
    }

    /// A length of `out` that serves [`finish_out`](Self::finish_out) with the entries
    /// added so far: about twice theirs, the store's data being laid out beside its
    /// encryption.
    pub const fn finish_out_len(&self) -> usize {
        self.len.saturating_add(STORE_DATA_ROOM).saturating_mul(2).saturating_add(STORE_ROOM)
    }

    /// A length of `out` that serves [`finish_signed_out`](Self::finish_signed_out) with
    /// the entries added so far, under `signer` and with `certificates`.
    pub fn finish_signed_out_len(
        &self,
        signer: &impl ContentSigner,
        certificates: &[&[u8]],
    ) -> usize {
        let certificates =
            certificates.iter().fold(0usize, |len, der| len.saturating_add(der.len()));
        self.finish_out_len()
            .saturating_add(signer.max_signature_value_len())
            .saturating_add(certificates)
    }

    /// Writes the DER store into the front of `out`, zeroized first and left so on every
    /// error, and returns its length: the data encrypted under `password` for
    /// `STORE_ENCRYPTION`, and the MAC over that under the key derived from `password` for
    /// `INTEGRITY_CHECK`, each derivation as `protection` has it and with its own salt from
    /// `rng` (`engineStore`). `out` is also where the data is laid out before it is
    /// encrypted: [`finish_out_len`](Self::finish_out_len) serves.
    ///
    /// # Errors
    /// The first step's that failed; and for the build itself, as an entry's step reports
    /// the same: as [`BCFKSError::PKIX`], [`PKIXError::KDF`] for a password the build of
    /// `bouncycastle-digest` refuses to protect under (the module docs), before anything is
    /// drawn or derived, or if a derivation refuses, [`PKIXError::InvalidForCreation`] for
    /// a derivation of less work than
    /// [`MIN_ITERATIONS`](crate::operator::mac::MIN_ITERATIONS), [`PKIXError::Cipher`] if
    /// `rng` fails or the cipher refuses, and [`PKIXError::NotAcceptedByPolicy`] for scrypt
    /// with no memory to run in; [`BCFKSError::InvalidForCreation`] for a derivation of more
    /// work or memory than a reader takes, or a salt length of zero or above
    /// [`STORE_SALT_LEN`]; [`BCFKSError::TooManyEntries`] for more entries than this
    /// module's reader compares the aliases of; and [`BCFKSError::ASN1`] if `out`, or the
    /// scratch in a step, is too small. A step also reports [`BCFKSError::DuplicateAlias`]
    /// for an alias another entry has, and what [`Certificate::from_der`] refuses of a
    /// certificate.
    pub fn finish_out(
        self,
        password: &PKCS12Password,
        protection: BCFKSProtection<'_>,
        rng: &mut dyn RNG,
        out: &mut [u8],
    ) -> Result<usize, BCFKSError> {
        self.write(Some(password), None::<(NoSigner, &[&[u8]])>, protection, rng, out)
    }

    /// As [`finish_out`](Self::finish_out), allocating the result.
    ///
    /// # Errors
    /// Those of [`finish_out`](Self::finish_out), less the small buffer.
    #[cfg(feature = "alloc")]
    pub fn finish(
        self,
        password: &PKCS12Password,
        protection: BCFKSProtection<'_>,
        rng: &mut dyn RNG,
    ) -> Result<alloc::vec::Vec<u8>, BCFKSError> {
        let mut out = alloc::vec![0u8; self.finish_out_len()];
        let len = self.finish_out(password, protection, rng, &mut out)?;
        out.truncate(len);
        Ok(out)
    }

    /// As [`finish_out`](Self::finish_out) for a store with a signature where that has a
    /// MAC: `signer`'s over the encrypted data, which must be ECDSA's or RSA's of PKCS #1
    /// v1.5 with SHA-512, and with it `certificates`, the signer's own first, each the DER
    /// of an X.509 certificate, or none if `certificates` is empty.
    /// [`finish_signed_out_len`](Self::finish_signed_out_len) serves for `out`.
    ///
    /// A signed store has no password. Its data is encrypted as Bouncy Castle Java
    /// encrypts it and expects to find it, under the key `protection` derives from the
    /// empty password, which anyone can derive: the signature is all that protects the
    /// store, and each key in it is under its entry's password.
    ///
    /// # Errors
    /// Those of [`finish_out`](Self::finish_out), less the password's; and as
    /// [`BCFKSError::PKIX`], [`PKIXError::AlgorithmMismatch`] for a signer of another
    /// algorithm and the signer's own.
    pub fn finish_signed_out(
        self,
        signer: impl ContentSigner,
        certificates: &[&[u8]],
        protection: BCFKSProtection<'_>,
        rng: &mut dyn RNG,
        out: &mut [u8],
    ) -> Result<usize, BCFKSError> {
        self.write(None, Some((signer, certificates)), protection, rng, out)
    }

    /// As [`finish_signed_out`](Self::finish_signed_out), allocating the result.
    ///
    /// # Errors
    /// Those of [`finish_signed_out`](Self::finish_signed_out), less the small buffer.
    #[cfg(feature = "alloc")]
    pub fn finish_signed(
        self,
        signer: impl ContentSigner,
        certificates: &[&[u8]],
        protection: BCFKSProtection<'_>,
        rng: &mut dyn RNG,
    ) -> Result<alloc::vec::Vec<u8>, BCFKSError> {
        let mut out = alloc::vec![0u8; self.finish_signed_out_len(&signer, certificates)];
        let len = self.finish_signed_out(signer, certificates, protection, rng, &mut out)?;
        out.truncate(len);
        Ok(out)
    }

    fn write<S: ContentSigner>(
        mut self,
        password: Option<&PKCS12Password>,
        signature: Option<(S, &[&[u8]])>,
        protection: BCFKSProtection<'_>,
        rng: &mut dyn RNG,
        out: &mut [u8],
    ) -> Result<usize, BCFKSError> {
        out.fill(0);
        let result = match self.error.take() {
            Some(e) => Err(e),
            None => self.write_store(password, signature, protection, rng, out),
        };
        if result.is_err() {
            out.fill(0);
            self.scratch.fill(0);
        }
        result
    }

    /// `engineStore`: the store's data, encrypted, then its integrity check.
    fn write_store<S: ContentSigner>(
        &self,
        password: Option<&PKCS12Password>,
        signature: Option<(S, &[&[u8]])>,
        mut protection: BCFKSProtection<'_>,
        rng: &mut dyn RNG,
        out: &mut [u8],
    ) -> Result<usize, BCFKSError> {
        // The password and the signer are refused before anything is drawn or derived.
        if let Some(password) = password {
            admit_protecting_password(password.as_utf8())?;
        }
        let function = protection.function;
        function.check()?;
        let salt_len = protection.salt_len;
        if salt_len == 0 || salt_len > STORE_SALT_LEN {
            return Err(BCFKSError::InvalidForCreation("a salt of this length"));
        }
        let integrity_algorithm = match &signature {
            Some((signer, certificates)) => {
                let algorithm = signer.algorithm_identifier();
                if algorithm.algorithm != ECDSA_WITH_SHA512
                    && algorithm.algorithm != SHA512_WITH_RSA_ENCRYPTION
                {
                    return Err(PKIXError::AlgorithmMismatch.into());
                }
                certificates_len(certificates)?;
                algorithm
            }
            None => hmac_identifier(protection.mac.hmac_id()),
        };
        let entries = self.scratch.get(..self.len).unwrap_or_default();
        let data_content = Encode::encoded_len(&1u32)?
            .saturating_add(Encode::encoded_len(&integrity_algorithm)?)
            .saturating_add(Encode::encoded_len(&self.creation_date)?)
            .saturating_add(Encode::encoded_len(&self.date)?)
            .saturating_add(with_header(Tag::SEQUENCE, true, entries.len()));
        let data_len = with_header(Tag::SEQUENCE, true, data_content);
        // What the reader allows itself in looking for two entries with one alias.
        let pairs = self.entries.saturating_mul(self.entries.saturating_sub(1)) / 2;
        if pairs > alias_comparisons(data_len) {
            return Err(BCFKSError::TooManyEntries);
        }
        // A signed store is encrypted under no password: `BCFKSLoadStoreParameter`'s
        // builder for a signing key has none (`Builder(OutputStream, PrivateKey)`), and
        // `engineStore` then derives from the purpose alone (:1211-1213).
        let none = PKCS12Password::new("")
            .map_err(|_| BCFKSError::InvalidForCreation("the empty password"))?;
        let password = password.unwrap_or(&none);

        // `getEncryptedObjectStoreData`: a salt, the key for STORE_ENCRYPTION, and in CCM
        // a nonce, in that order.
        let body = out.get_mut(STORE_GAP..).ok_or_else(|| too_small(STORE_GAP))?;
        let encrypted_len = {
            let salt = drawn_salt(rng, salt_len)?;
            let salt = salt.get(..salt_len).unwrap_or_default();
            let input: KeyMaterial<KDF_INPUT_LEN> = kdf_input(password, Purpose::StoreEncryption)?;
            let mut params = [0u8; PARAMS_LEN];
            let memory = protection.scrypt_memory.as_deref_mut();
            let encryptor =
                function.encryptor(&input, salt, memory, self.key_wrap, rng, &mut params)?;
            let plain = |plain: &mut [u8]| {
                let mut writer = Writer::new(plain);
                writer.write_header(SEQUENCE, data_content as u64)?;
                writer.write(&1u32)?;
                writer.write(&integrity_algorithm)?;
                writer.write(&self.creation_date)?;
                writer.write(&self.date)?;
                writer.write_header(SEQUENCE, entries.len() as u64)?;
                Ok(writer.write_bytes(entries)?)
            };
            encrypt_out(encryptor, data_len, plain, body)?
        };
        let (data, check) = body.split_at_mut_checked(encrypted_len).unwrap_or_default();

        let check_len = match signature {
            Some((signer, certificates)) => signature_check(signer, certificates, data, check)?,
            None => {
                // `engineStore`: a new salt for the MAC's key, which is derived for
                // INTEGRITY_CHECK at 64 octets.
                let salt = drawn_salt(rng, salt_len)?;
                let salt = salt.get(..salt_len).unwrap_or_default();
                let input: KeyMaterial<KDF_INPUT_LEN> =
                    kdf_input(password, Purpose::IntegrityCheck)?;
                let memory = protection.scrypt_memory.as_deref_mut();
                let mut dk = function.mac_key(&input, salt, memory)?;
                let mut mac = [0u8; MAX_MAC_LEN];
                let mac_len = protection.mac.named().hmac_out(&mut dk, data, &mut mac)?;
                let mut params = [0u8; PARAMS_LEN];
                let integrity_check = PbkdMacIntegrityCheck {
                    mac_algorithm: integrity_algorithm,
                    pbkd_algorithm: function.identifier(salt, MAC_KEY_LEN, &mut params)?,
                    mac: OctetString::new(mac.get(..mac_len).unwrap_or_default()),
                };
                encode_to_slice(&integrity_check, check)?.len()
            }
        };

        let body_len = encrypted_len.saturating_add(check_len);
        let mut header = [0u8; STORE_GAP];
        let header_len = {
            let mut writer = Writer::new(&mut header);
            writer.write_header(SEQUENCE, body_len as u64)?;
            writer.position()
        };
        let body_end = STORE_GAP.saturating_add(body_len);
        let total = header_len.saturating_add(body_len);
        out.copy_within(STORE_GAP..body_end, header_len);
        out.get_mut(total..body_end).unwrap_or_default().fill(0);
        out.get_mut(..header_len)
            .unwrap_or_default()
            .copy_from_slice(header.get(..header_len).unwrap_or_default());
        Ok(total)
    }
}

/// The entries' count and length: nothing of what they hold.
impl core::fmt::Debug for BCFKSBuilder<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BCFKSBuilder")
            .field("entries", &self.entries)
            .field("len", &self.len)
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

/// The length of a private key's `certificates` one after another, of which there must be
/// one at least.
fn chain_len(certificates: &[&[u8]]) -> Result<usize, BCFKSError> {
    if certificates.is_empty() {
        return Err(BCFKSError::InvalidForCreation("a private key with no certificate"));
    }
    certificates_len(certificates)
}

/// Writes `certificates` as a `SEQUENCE OF Certificate` to the front of `out`, in the
/// order given.
fn write_chain(certificates: &[&[u8]], out: &mut [u8]) -> Result<(), BCFKSError> {
    let len = certificates.iter().fold(0usize, |len, der| len.saturating_add(der.len()));
    let mut writer = Writer::new(out);
    writer.write_header(SEQUENCE, len as u64)?;
    for der in certificates {
        writer.write_bytes(der)?;
    }
    Ok(())
}

/// Writes `[0] EXPLICIT SignatureCheck` with `signer`'s signature over `data` to the front
/// of `out`, and returns its length.
fn signature_check(
    mut signer: impl ContentSigner,
    certificates: &[&[u8]],
    data: &[u8],
    out: &mut [u8],
) -> Result<usize, BCFKSError> {
    let algorithm = signer.algorithm_identifier();
    let algorithm_len = Encode::encoded_len(&algorithm)?;
    let chain_len = certificates.iter().fold(0usize, |len, der| len.saturating_add(der.len()));
    let chain_seq_len = with_header(Tag::SEQUENCE, true, chain_len);
    let certificates_len =
        if certificates.is_empty() { 0 } else { with_header(Tag::context(0), true, chain_seq_len) };
    // The value is written past where everything before it ends at the latest, its
    // length being the signer's to say, and then moved to follow it: three headers of six
    // octets at most and the BIT STRING's count of unused bits.
    let max_value_len = signer.max_signature_value_len();
    let before_max = algorithm_len.saturating_add(certificates_len).saturating_add(24);
    let required = before_max.saturating_add(max_value_len);
    let value = out
        .get_mut(before_max..)
        .and_then(|value| value.get_mut(..max_value_len))
        .ok_or_else(|| too_small(required))?;
    signer.do_update(data);
    let value_len = signer.do_final_out(value)?;
    if value_len == 0 || value_len > max_value_len {
        return Err(BCFKSError::InvalidForCreation("a signature of this length"));
    }
    let bits_len = with_header(Tag::BIT_STRING, false, value_len.saturating_add(1));
    let check_content = algorithm_len.saturating_add(certificates_len).saturating_add(bits_len);
    let check_len = with_header(Tag::SEQUENCE, true, check_content);
    let total = with_header(Tag::context(0), true, check_len);
    let before = total.saturating_sub(value_len);
    {
        let mut writer = Writer::new(out.get_mut(..before).ok_or_else(|| too_small(required))?);
        writer.write_header(EXPLICIT_0, check_len as u64)?;
        writer.write_header(SEQUENCE, check_content as u64)?;
        writer.write(&algorithm)?;
        if !certificates.is_empty() {
            writer.write_header(EXPLICIT_0, chain_seq_len as u64)?;
            writer.write_header(SEQUENCE, chain_len as u64)?;
            for der in certificates {
                writer.write_bytes(der)?;
            }
        }
        writer.write_header(BIT_STRING, value_len.saturating_add(1) as u64)?;
        // No unused bits.
        writer.write_bytes(&[0])?;
    }
    out.copy_within(before_max..before_max.saturating_add(value_len), before);
    out.get_mut(total..before_max.saturating_add(max_value_len)).unwrap_or_default().fill(0);
    Ok(total)
}
