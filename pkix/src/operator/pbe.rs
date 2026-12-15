//! Encryption under a password: [`PBES2Encryptor`] and [`PBES2Decryptor`] are the
//! [`PasswordEncryptor`] and [`PasswordDecryptor`] for PBES2 (RFC 8018 Section 6.2) with
//! PBKDF2 under HMAC over SHA-2 and AES in CBC. A CMS password recipient (RFC 5652 Section
//! 6.2.4) is given the content-encryption key by a [`PBKDF2_PWRI_KEKKeyWrapper`] or a
//! [`PBKDF2_AESKeyWrapper`], and recovers it with a [`PBKDF2KeyUnwrapper`].
//!
//! # 🚨 Security Considerations 🚨
//!
//! Encryption under a password is as strong as the password: anyone who holds the
//! ciphertext can test guesses offline, at the cost the iteration count sets. Use a salt
//! drawn afresh from an RNG and as high a count as the reader will bear.
//!
//! CBC gives no integrity. A wrong password or an altered ciphertext is usually reported
//! as a padding failure, but about one time in 256 it is not, and the output is then
//! garbage that the caller must not take for the value; nor should a padding failure be
//! reported to whoever supplied the ciphertext in a way they can measure. A structure that
//! needs integrity carries its own (a PKCS #12 file's MAC).
//!
//! The parameters a decryptor works from are the message's own, and so are an attacker's
//! to choose: [`PBES2Decryptor`] refuses an iteration count above its limit, which bounds
//! the work one message can ask for.

use core::marker::PhantomData;
use core::num::NonZeroU32;

use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::symmetric_key::{BlockDecryptionKey, BlockEncryptionKey, FromKeyMaterial};
use bouncycastle_core::traits::{BlockCipherEncryptor, RNG, RNGExt};
use bouncycastle_digest::sha1::SHA1;
use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512};
use bouncycastle_symmetric::aes::{AES128Key, AES192Key, AES256Key};
use bouncycastle_symmetric::modes::{Blocks, CBC};
use bouncycastle_symmetric::tdes::TDES3Key;
use bouncycastle_utils::ct::Condition;
use bouncycastle_utils::secret::Secret;

use crate::PKIXError;
use crate::asn1::{Asn1, Config, OID, OctetString, oid};
use crate::operator::aes::{
    AESAlgorithm, AESInputDecryptor, AESInputDecryptorProvider, AESKeyLen, AESKeyWrap, AESMode,
    AESOutputEncryptor,
};
use crate::operator::mac::{
    DEFAULT_MAX_ITERATIONS, ID_HMAC_WITH_SHA1, ID_PBKDF2, MACHash, MAX_MAC_LEN, PBKDF2_params,
    PBKDF2AlgorithmIdentifier, PBKDF2Salt, SHA2, creation_iterations, identifier_in, pbkdf2_key,
    with_null,
};
use crate::operator::oid::{
    DES_EDE3_CBC, ID_AES128_CBC, ID_AES128_WRAP, ID_AES192_CBC, ID_AES192_WRAP, ID_AES256_CBC,
    ID_AES256_WRAP, ID_ALG_PWRI_KEK,
};
use crate::operator::{
    InputDecryptor, InputDecryptorProvider, KeyUnwrapper, KeyWrapper, OutputEncryptor, Password,
    PasswordDecryptor, PasswordEncryptor, zeroized_on_error,
};
use crate::x509::{AlgorithmIdentifier, AlgorithmParameters};

/// `id-PBES2 ::= { iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) pkcs-5(5) 13 }`
/// (RFC 8018 Appendix A.4).
pub const ID_PBES2: OID<'static> = oid!("1.2.840.113549.1.5.13");

/// `PBES2-params ::= SEQUENCE { keyDerivationFunc AlgorithmIdentifier, encryptionScheme
/// AlgorithmIdentifier }` (RFC 8018 Appendix A.4).
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
#[allow(non_camel_case_types)]
pub struct PBES2_params<'a> {
    /// The key derivation function, `id-PBKDF2` with [`PBKDF2_params`].
    pub key_derivation_func: PBKDF2AlgorithmIdentifier<'a>,
    /// "The underlying encryption scheme", with its parameters.
    pub encryption_scheme: AlgorithmIdentifier<'a>,
}

/// A [`PasswordEncryptor`] for PBES2 (RFC 8018 Section 6.2.1): the key is PBKDF2's under
/// HMAC over `H`, and the cipher AES in CBC with a `KEY_LEN`-octet key and an IV drawn when
/// the encryptor is made.
pub struct PBES2Encryptor<'s, H: MACHash, const KEY_LEN: usize> {
    algorithm: AlgorithmIdentifier<'s>,
    cipher: AESOutputEncryptor<KEY_LEN>,
    _hash: PhantomData<H>,
}

impl<'s, H: MACHash, const KEY_LEN: usize> PBES2Encryptor<'s, H, KEY_LEN>
where
    AESAlgorithm<KEY_LEN>: AESKeyLen<KEY_LEN>,
{
    /// An encryptor keyed from `password` with `salt` and `iterations` of PBKDF2, its IV
    /// from `rng`. The parameters are encoded into `scratch`, which must hold them:
    /// [`params_scratch_len`](crate::operator::mac::params_scratch_len) of the salt's length serves.
    /// `scratch` is borrowed for as long as the encryptor lives, so once a builder has
    /// taken the encryptor the same buffer serves the next: one is enough for a loop.
    ///
    /// # Errors
    /// [`PKIXError::InvalidForCreation`] for fewer than
    /// [`MIN_ITERATIONS`](crate::operator::mac::MIN_ITERATIONS), zero included,
    /// [`PKIXError::KDF`] if the derivation refuses, [`PKIXError::Cipher`] if `rng` fails,
    /// and [`PKIXError::ASN1`] if `scratch` is too small.
    pub fn new(
        password: &Password,
        salt: &[u8],
        iterations: u32,
        rng: &mut dyn RNG,
        scratch: &'s mut [u8],
    ) -> Result<Self, PKIXError> {
        let count = creation_iterations(iterations)?;
        let dk = pbkdf2_key::<H>(password, salt, count, KEY_LEN)?;
        let cipher = AESOutputEncryptor::from_key_bytes(
            AESMode::CBC,
            dk.ref_to_bytes(),
            dk.security_strength(),
            rng,
        )?;
        let parameters = PBES2_params {
            key_derivation_func: PBKDF2AlgorithmIdentifier {
                algorithm: ID_PBKDF2,
                parameters: PBKDF2_params {
                    salt: PBKDF2Salt::Specified(OctetString::new(salt)),
                    iteration_count: iterations,
                    key_length: Some(KEY_LEN as u32),
                    prf: Some(with_null(H::HMAC_ID)),
                },
            },
            encryption_scheme: cipher.algorithm_identifier(),
        };
        let algorithm = identifier_in(ID_PBES2, &parameters, scratch)?;
        Ok(PBES2Encryptor { algorithm, cipher, _hash: PhantomData })
    }

    /// [`new`](Self::new) with its parameters in a `Vec` that is lengthened to what they
    /// need: an empty one will do. What it held is overwritten.
    ///
    /// # Errors
    /// As [`new`](Self::new), less the scratch's.
    #[cfg(feature = "alloc")]
    pub fn new_vec_backed(
        password: &Password,
        salt: &[u8],
        iterations: u32,
        rng: &mut dyn RNG,
        scratch: &'s mut alloc::vec::Vec<u8>,
    ) -> Result<Self, PKIXError> {
        Self::new(
            password,
            salt,
            iterations,
            rng,
            crate::operator::mac::params_scratch(salt, scratch),
        )
    }
}

impl<'s, H: MACHash, const KEY_LEN: usize> PasswordEncryptor<'s> for PBES2Encryptor<'s, H, KEY_LEN>
where
    AESAlgorithm<KEY_LEN>: AESKeyLen<KEY_LEN>,
{
    fn algorithm_identifier(&self) -> AlgorithmIdentifier<'s> {
        self.algorithm.clone()
    }

    fn encrypted_len(&self, plaintext_len: usize) -> usize {
        self.cipher.encrypted_len(plaintext_len)
    }

    fn encrypt_out(self, plaintext: &[u8], out: &mut [u8]) -> Result<usize, PKIXError> {
        zeroized_on_error(out, |out| self.cipher.encrypt_out(plaintext, out))
    }
}

/// A [`PasswordDecryptor`] for PBES2 with the parameters the structure names: PBKDF2 under
/// HMAC with SHA-2, a specified salt, and AES in CBC at any of its key lengths. An
/// iteration count above the decryptor's maximum is refused, and so is a `keyLength` that
/// is not the cipher's. A count as low as one is read, since what was encrypted so can
/// be opened no other way:
/// [`MIN_ITERATIONS`](crate::operator::mac::MIN_ITERATIONS) is the least that is written,
/// and the least a MAC is verified with.
pub struct PBES2Decryptor<'k> {
    password: &'k Password,
    max_iterations: u32,
}

impl<'k> PBES2Decryptor<'k> {
    /// A decryptor over `password`, accepting up to
    /// [`DEFAULT_MAX_ITERATIONS`].
    pub const fn new(password: &'k Password) -> Self {
        PBES2Decryptor { password, max_iterations: DEFAULT_MAX_ITERATIONS }
    }

    /// Accepts up to `max_iterations`: the work a message may ask of this decryptor.
    pub const fn with_max_iterations(mut self, max_iterations: u32) -> Self {
        self.max_iterations = max_iterations;
        self
    }

    /// The iteration count `algorithm` asks of [`decrypt_out`](Self::decrypt_out), for a
    /// caller that bounds the counts of several.
    ///
    /// # Errors
    /// [`PKIXError::AlgorithmMismatch`] and [`PKIXError::ASN1`], as decryption reports them.
    pub(crate) fn iterations(algorithm: &AlgorithmIdentifier<'_>) -> Result<u32, PKIXError> {
        Ok(Self::parameters(algorithm)?.key_derivation_func.parameters.iteration_count)
    }

    fn parameters<'a>(algorithm: &AlgorithmIdentifier<'a>) -> Result<PBES2_params<'a>, PKIXError> {
        if algorithm.algorithm != ID_PBES2 {
            return Err(PKIXError::AlgorithmMismatch);
        }
        let Some(AlgorithmParameters::Unknown(parameters)) = &algorithm.parameters else {
            return Err(PKIXError::AlgorithmMismatch);
        };
        // Under BER, as the MAC verifiers read theirs: a file that is BER has them so.
        let parameters = parameters.decode_as::<PBES2_params<'_>>(&Config::BER)?;
        if parameters.key_derivation_func.algorithm != ID_PBKDF2 {
            return Err(PKIXError::AlgorithmMismatch);
        }
        Ok(parameters)
    }

    fn decrypt(
        &self,
        algorithm: &AlgorithmIdentifier<'_>,
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, PKIXError> {
        let parameters = Self::parameters(algorithm)?;
        let kdf = &parameters.key_derivation_func;
        let PBKDF2Salt::Specified(salt) = &kdf.parameters.salt else {
            return Err(PKIXError::AlgorithmMismatch);
        };
        // An absent prf is HMAC with SHA-1, which is not served.
        let prf = SHA2::hmac(kdf.parameters.prf.as_ref().ok_or(PKIXError::AlgorithmMismatch)?)?;
        let scheme = &parameters.encryption_scheme;
        let key_len: usize = if scheme.algorithm == ID_AES128_CBC {
            16
        } else if scheme.algorithm == ID_AES192_CBC {
            24
        } else if scheme.algorithm == ID_AES256_CBC {
            32
        } else {
            return Err(PKIXError::AlgorithmMismatch);
        };
        const { assert!(MAX_MAC_LEN >= 32) };
        if kdf.parameters.key_length.is_some_and(|len| len as usize != key_len) {
            return Err(PKIXError::AlgorithmMismatch);
        }
        if kdf.parameters.iteration_count > self.max_iterations {
            return Err(PKIXError::NotAcceptedByPolicy);
        }
        let iterations =
            NonZeroU32::new(kdf.parameters.iteration_count).ok_or(PKIXError::AlgorithmMismatch)?;
        let salt = salt.as_bytes();
        let dk = match prf {
            SHA2::SHA224 => pbkdf2_key::<SHA224>(self.password, salt, iterations, key_len)?,
            SHA2::SHA256 => pbkdf2_key::<SHA256>(self.password, salt, iterations, key_len)?,
            SHA2::SHA384 => pbkdf2_key::<SHA384>(self.password, salt, iterations, key_len)?,
            SHA2::SHA512 => pbkdf2_key::<SHA512>(self.password, salt, iterations, key_len)?,
        };
        decryptor(&AESInputDecryptorProvider::new(), scheme, &dk)?.decrypt_out(ciphertext, out)
    }
}

impl PasswordDecryptor for PBES2Decryptor<'_> {
    fn decrypt_out(
        &self,
        algorithm: &AlgorithmIdentifier<'_>,
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, PKIXError> {
        zeroized_on_error(out, |out| self.decrypt(algorithm, ciphertext, out))
    }
}

/// What encrypts the content-encryption key for a CMS password recipient (RFC 5652 Section
/// 6.2.4), as the message builders' `add_password_recipient` takes it:
/// [`PBKDF2_PWRI_KEKKeyWrapper`] and [`PBKDF2_AESKeyWrapper`].
pub trait PasswordKeyWrapper: sealed::PasswordWrap {}

impl<W: sealed::PasswordWrap> PasswordKeyWrapper for W {}

/// The octets [`sealed::PasswordWrap::wrap_out`] encodes the key-encryption algorithm's
/// parameters in: `id-alg-PWRI-KEK`'s are an AES-CBC identifier with its IV, of 31.
pub(crate) const KEY_ENCRYPTION_PARAMETERS_LEN: usize = 32;

pub(crate) mod sealed {
    use bouncycastle_core::traits::RNG;

    use super::KEY_ENCRYPTION_PARAMETERS_LEN;
    use crate::PKIXError;
    use crate::x509::AlgorithmIdentifier;

    pub trait PasswordWrap {
        /// `keyDerivationAlgorithm`: how the key-encryption key comes of the password.
        fn key_derivation_algorithm(&self) -> AlgorithmIdentifier<'_>;

        /// Writes the encrypted `key` into the front of `out`, zeroized first and left so
        /// on every error, and returns `keyEncryptionAlgorithm` as this key is under it,
        /// its parameters encoded in `parameters`, with the encrypted key's length. What
        /// the key wrap draws comes from `rng`; one that draws nothing does not use it.
        fn wrap_out<'p>(
            &self,
            rng: &mut dyn RNG,
            key: &[u8],
            parameters: &'p mut [u8; KEY_ENCRYPTION_PARAMETERS_LEN],
            out: &mut [u8],
        ) -> Result<(AlgorithmIdentifier<'p>, usize), PKIXError>;
    }
}

/// A password recipient's `keyDerivationAlgorithm`, encoded into `scratch`: PBKDF2 (RFC
/// 3211 Section 2.1) with every field written, the `prf` HMAC over `H` and never left to
/// its default, HMAC with SHA-1.
fn password_recipient_kdf<'s, H: MACHash>(
    salt: &[u8],
    iterations: u32,
    kek_len: usize,
    scratch: &'s mut [u8],
) -> Result<AlgorithmIdentifier<'s>, PKIXError> {
    let parameters = PBKDF2_params {
        salt: PBKDF2Salt::Specified(OctetString::new(salt)),
        iteration_count: iterations,
        key_length: Some(kek_len as u32),
        prf: Some(with_null(H::HMAC_ID)),
    };
    identifier_in(ID_PBKDF2, &parameters, scratch)
}

/// Writes a CMS password recipient's key under the AES key wrap (RFC 3565 Section 2.5),
/// its `KEK_LEN`-octet key-encryption key PBKDF2's under HMAC over `H`; the
/// content-encryption key must be an AES key. The key wrap is the library's own, called
/// whole, but of the readers tried only this crate's takes the form: OpenSSL 3.0 and
/// bc-java 1.88 read [`PBKDF2_PWRI_KEKKeyWrapper`]'s alone.
///
/// # 🚨 Security Considerations 🚨
///
/// The key is as strong as the password: anyone who holds the message can test guesses
/// offline, at the cost the iteration count sets.
#[allow(non_camel_case_types)]
pub struct PBKDF2_AESKeyWrapper<'s, H: MACHash, const KEK_LEN: usize>
where
    AESAlgorithm<KEK_LEN>: AESKeyLen<KEK_LEN>,
{
    key_derivation: AlgorithmIdentifier<'s>,
    key_wrap: AESKeyWrap<KEK_LEN>,
    _hash: PhantomData<H>,
}

/// [`PBKDF2_AESKeyWrapper`] with the AES key wrap under an AES-128 key.
#[allow(non_camel_case_types)]
pub type PBKDF2_AES128KeyWrapper<'s, H> = PBKDF2_AESKeyWrapper<'s, H, 16>;
/// [`PBKDF2_AESKeyWrapper`] with the AES key wrap under an AES-256 key.
#[allow(non_camel_case_types)]
pub type PBKDF2_AES256KeyWrapper<'s, H> = PBKDF2_AESKeyWrapper<'s, H, 32>;

impl<'s, H: MACHash, const KEK_LEN: usize> PBKDF2_AESKeyWrapper<'s, H, KEK_LEN>
where
    AESAlgorithm<KEK_LEN>: AESKeyLen<KEK_LEN>,
{
    /// A wrapper keyed from `password` with `salt` and `iterations` of PBKDF2. The salt is
    /// taken as it is, of any length; draw one afresh from an RNG for each recipient. The
    /// derivation's parameters are encoded into `scratch`, which must hold them:
    /// [`params_scratch_len`](crate::operator::mac::params_scratch_len) of the salt's length serves.
    ///
    /// # Errors
    /// [`PKIXError::InvalidForCreation`] for fewer than
    /// [`MIN_ITERATIONS`](crate::operator::mac::MIN_ITERATIONS), zero included,
    /// [`PKIXError::ASN1`] if `scratch` is too small, and [`PKIXError::KDF`] if the
    /// derivation refuses.
    pub fn new(
        password: &Password,
        salt: &[u8],
        iterations: u32,
        scratch: &'s mut [u8],
    ) -> Result<Self, PKIXError> {
        let count = creation_iterations(iterations)?;
        let key_derivation = password_recipient_kdf::<H>(salt, iterations, KEK_LEN, scratch)?;
        let dk = pbkdf2_key::<H>(password, salt, count, KEK_LEN)?;
        let key_wrap = AESKeyWrap::from_key_material_allow_weak(&typed(&dk)?)?;
        Ok(PBKDF2_AESKeyWrapper { key_derivation, key_wrap, _hash: PhantomData })
    }

    /// [`new`](Self::new) with its parameters in a `Vec` that is lengthened to what they
    /// need: an empty one will do. What it held is overwritten.
    ///
    /// # Errors
    /// As [`new`](Self::new), less the scratch's.
    #[cfg(feature = "alloc")]
    pub fn new_vec_backed(
        password: &Password,
        salt: &[u8],
        iterations: u32,
        scratch: &'s mut alloc::vec::Vec<u8>,
    ) -> Result<Self, PKIXError> {
        Self::new(password, salt, iterations, crate::operator::mac::params_scratch(salt, scratch))
    }
}

impl<H: MACHash, const KEK_LEN: usize> sealed::PasswordWrap for PBKDF2_AESKeyWrapper<'_, H, KEK_LEN>
where
    AESAlgorithm<KEK_LEN>: AESKeyLen<KEK_LEN>,
{
    fn key_derivation_algorithm(&self) -> AlgorithmIdentifier<'_> {
        self.key_derivation.clone()
    }

    fn wrap_out<'p>(
        &self,
        rng: &mut dyn RNG,
        key: &[u8],
        _parameters: &'p mut [u8; KEY_ENCRYPTION_PARAMETERS_LEN],
        out: &mut [u8],
    ) -> Result<(AlgorithmIdentifier<'p>, usize), PKIXError> {
        let len = zeroized_on_error(out, |out| {
            // RFC 3565 Section 2.5: "The encryptedKey field MUST be the result of the AES key
            // wrap algorithm applied to the AES CEK value."
            if !matches!(key.len(), 16 | 24 | 32) {
                return Err(PKIXError::Cipher(SymmetricCipherError::InvalidInputLength(
                    "the AES key wrap of a password recipient is of an AES key",
                )));
            }
            self.key_wrap.wrap_out(rng, key, out)
        })?;
        // "The keyEncryptionAlgorithm algorithm field MUST be one of the OIDs defined in
        // section 2.3.2 indicating the AES wrap function is used to wrap the AES CEK. The
        // keyEncryptionAlgorithm parameters field MUST be absent."
        Ok((KeyWrapper::algorithm_identifier(&self.key_wrap), len))
    }
}

/// The key-encryption key of a [`PBKDF2_PWRI_KEKKeyWrapper`]: the AES key in CBC of its
/// length.
enum PwriAESKey {
    AES128(AES128Key<CBC<Blocks>>),
    AES192(AES192Key<CBC<Blocks>>),
    AES256(AES256Key<CBC<Blocks>>),
}

/// Writes a CMS password recipient's key under `id-alg-PWRI-KEK` (RFC 3211 Section 2.3)
/// over AES in CBC, its `KEK_LEN`-octet key-encryption key PBKDF2's under HMAC over `H`.
/// This is the form to interoperate with: OpenSSL and bc-java write it and read no other.
///
/// Each key wrapped draws its IV and its padding from the RNG given with it.
///
/// # 🚨 Security Considerations 🚨
///
/// The key is as strong as the password: anyone who holds the message can test guesses
/// offline, at the cost the iteration count sets. The key wrap's check value is 24 bits
/// and authenticates nothing more: about one wrong password in 2^24 yields a key, which is
/// then not the content's.
#[allow(non_camel_case_types)]
pub struct PBKDF2_PWRI_KEKKeyWrapper<'s, H: MACHash, const KEK_LEN: usize>
where
    AESAlgorithm<KEK_LEN>: AESKeyLen<KEK_LEN>,
{
    key_derivation: AlgorithmIdentifier<'s>,
    kek: PwriAESKey,
    _hash: PhantomData<H>,
}

/// [`PBKDF2_PWRI_KEKKeyWrapper`] with an AES-128 key-encryption key.
#[allow(non_camel_case_types)]
pub type PBKDF2_PWRI_KEK_AES128KeyWrapper<'s, H> = PBKDF2_PWRI_KEKKeyWrapper<'s, H, 16>;
/// [`PBKDF2_PWRI_KEKKeyWrapper`] with an AES-256 key-encryption key.
#[allow(non_camel_case_types)]
pub type PBKDF2_PWRI_KEK_AES256KeyWrapper<'s, H> = PBKDF2_PWRI_KEKKeyWrapper<'s, H, 32>;

impl<'s, H: MACHash, const KEK_LEN: usize> PBKDF2_PWRI_KEKKeyWrapper<'s, H, KEK_LEN>
where
    AESAlgorithm<KEK_LEN>: AESKeyLen<KEK_LEN>,
{
    /// A wrapper keyed from `password` with `salt` and `iterations` of PBKDF2. The salt is
    /// taken as it is, of any length; draw one afresh from an RNG
    /// for each recipient. The derivation's parameters are encoded into `scratch`, which
    /// must hold them: [`params_scratch_len`](crate::operator::mac::params_scratch_len) of the salt's length serves.
    ///
    /// # Errors
    /// [`PKIXError::InvalidForCreation`] for fewer than
    /// [`MIN_ITERATIONS`](crate::operator::mac::MIN_ITERATIONS), zero included,
    /// [`PKIXError::ASN1`] if `scratch` is too small, and [`PKIXError::KDF`] if the
    /// derivation refuses.
    pub fn new(
        password: &Password,
        salt: &[u8],
        iterations: u32,
        scratch: &'s mut [u8],
    ) -> Result<Self, PKIXError> {
        let count = creation_iterations(iterations)?;
        let key_derivation = password_recipient_kdf::<H>(salt, iterations, KEK_LEN, scratch)?;
        let dk = pbkdf2_key::<H>(password, salt, count, KEK_LEN)?;
        let kek = match KEK_LEN {
            16 => PwriAESKey::AES128(FromKeyMaterial::from_key_material_allow_weak(&typed(&dk)?)?),
            24 => PwriAESKey::AES192(FromKeyMaterial::from_key_material_allow_weak(&typed(&dk)?)?),
            _ => PwriAESKey::AES256(FromKeyMaterial::from_key_material_allow_weak(&typed(&dk)?)?),
        };
        Ok(PBKDF2_PWRI_KEKKeyWrapper { key_derivation, kek, _hash: PhantomData })
    }

    /// [`new`](Self::new) with its parameters in a `Vec` that is lengthened to what they
    /// need: an empty one will do. What it held is overwritten.
    ///
    /// # Errors
    /// As [`new`](Self::new), less the scratch's.
    #[cfg(feature = "alloc")]
    pub fn new_vec_backed(
        password: &Password,
        salt: &[u8],
        iterations: u32,
        scratch: &'s mut alloc::vec::Vec<u8>,
    ) -> Result<Self, PKIXError> {
        Self::new(password, salt, iterations, crate::operator::mac::params_scratch(salt, scratch))
    }
}

impl<H: MACHash, const KEK_LEN: usize> sealed::PasswordWrap
    for PBKDF2_PWRI_KEKKeyWrapper<'_, H, KEK_LEN>
where
    AESAlgorithm<KEK_LEN>: AESKeyLen<KEK_LEN>,
{
    fn key_derivation_algorithm(&self) -> AlgorithmIdentifier<'_> {
        self.key_derivation.clone()
    }

    fn wrap_out<'p>(
        &self,
        rng: &mut dyn RNG,
        key: &[u8],
        parameters: &'p mut [u8; KEY_ENCRYPTION_PARAMETERS_LEN],
        out: &mut [u8],
    ) -> Result<(AlgorithmIdentifier<'p>, usize), PKIXError> {
        out.fill(0);
        let wrapped = match &self.kek {
            PwriAESKey::AES128(kek) => pwri_kek_wrap(kek, rng, key, out),
            PwriAESKey::AES192(kek) => pwri_kek_wrap(kek, rng, key, out),
            PwriAESKey::AES256(kek) => pwri_kek_wrap(kek, rng, key, out),
        };
        let identified = wrapped.and_then(|(iv, len)| {
            // RFC 3211 Section 2.2: "The AlgorithmIdentifier parameters field for this
            // algorithm contains the KEK encryption algorithm used with the the key wrap
            // algorithm specified in section 2.3", which is AES in CBC with the IV the
            // key was encrypted under as its own parameters (RFC 3565 Section 4.1).
            let mut iv_der = [0u8; 2 + PWRI_KEK_BLOCK_LEN];
            let cbc = <AESAlgorithm<KEK_LEN> as AESKeyLen<KEK_LEN>>::CBC;
            let cipher = identifier_in(cbc, &OctetString::new(&iv), &mut iv_der)?;
            Ok((identifier_in(ID_ALG_PWRI_KEK, &cipher, parameters)?, len))
        });
        if identified.is_err() {
            out.fill(0);
        }
        identified
    }
}

/// Recovers the content-encryption key of a CMS password recipient (RFC 5652 Section
/// 6.2.4) from the password, with the algorithms the recipient information names.
///
/// The key-encryption key is PBKDF2's (RFC 3211 Section 2.1) under HMAC with SHA-1, which
/// an absent `prf` means, or with SHA-2, over a specified salt. [`PBES2Decryptor`] refuses
/// an absent `prf`; it is taken here because the default (`DEFAULT algid-hmacWithSHA1`,
/// RFC 8018 Appendix A.2) is what OpenSSL 3.0 and bc-java 1.88 write for a password
/// recipient. The content-encryption key is under it in one of two forms: the AES key
/// wrap, `id-aes128-wrap`, `id-aes192-wrap` or `id-aes256-wrap` with no parameters (RFC
/// 3565 Section 2.5), or `id-alg-PWRI-KEK` (RFC 3211 Section 2.3) over AES or three-key
/// triple-DES in CBC.
///
/// An iteration count above the unwrapper's maximum is refused before any derivation, and
/// so is a `keyLength` that is not the key-encryption key's.
///
/// # 🚨 Security Considerations 🚨
///
/// The key is as strong as the password: anyone who holds the message can test guesses
/// offline. Neither form authenticates the key beyond a check value, of 64 bits in the AES
/// key wrap (RFC 3394 Section 2.2.3.1) and of 24 in `id-alg-PWRI-KEK`, so under the latter
/// a wrong password is refused as [`PKIXError::Cipher`] except, at most, about once in
/// 2^24 tries, when the key that comes out is not the content's.
pub struct PBKDF2KeyUnwrapper<'k> {
    password: &'k Password,
    max_iterations: u32,
}

/// The pseudorandom function of a password recipient's PBKDF2.
enum Prf {
    SHA1,
    SHA2(SHA2),
}

/// The key-encryption algorithm of a password recipient.
enum PasswordKeyWrap {
    /// The AES key wrap under a key of this length.
    AESWrap(usize),
    /// `id-alg-PWRI-KEK` over AES in CBC under a key of this length, with its IV.
    PwriAES(usize, [u8; 16]),
    /// `id-alg-PWRI-KEK` over three-key triple-DES in CBC, with its IV.
    PwriTDES([u8; 8]),
}

impl PasswordKeyWrap {
    fn named_by(algorithm: &AlgorithmIdentifier<'_>) -> Result<Self, PKIXError> {
        let id = &algorithm.algorithm;
        if *id != ID_ALG_PWRI_KEK {
            let kek_len = if *id == ID_AES128_WRAP {
                16
            } else if *id == ID_AES192_WRAP {
                24
            } else if *id == ID_AES256_WRAP {
                32
            } else {
                return Err(PKIXError::AlgorithmMismatch);
            };
            // RFC 3565 Section 2.5: "The keyEncryptionAlgorithm parameters field MUST be
            // absent."
            return match algorithm.parameters {
                None => Ok(PasswordKeyWrap::AESWrap(kek_len)),
                Some(_) => Err(PKIXError::AlgorithmMismatch),
            };
        }
        // RFC 3211 Section 2.2: "The AlgorithmIdentifier parameters field for this
        // algorithm contains the KEK encryption algorithm used with the the key wrap
        // algorithm specified in section 2.3."
        let Some(AlgorithmParameters::Unknown(parameters)) = &algorithm.parameters else {
            return Err(PKIXError::AlgorithmMismatch);
        };
        let cipher = parameters
            .decode_as::<AlgorithmIdentifier<'_>>(&Config::DER)
            .map_err(|_| PKIXError::AlgorithmMismatch)?;
        let Some(AlgorithmParameters::Unknown(iv)) = &cipher.parameters else {
            return Err(PKIXError::AlgorithmMismatch);
        };
        let iv = iv
            .decode_as::<OctetString<'_>>(&Config::DER)
            .map_err(|_| PKIXError::AlgorithmMismatch)?;
        let iv = iv.as_bytes();
        let id = &cipher.algorithm;
        if *id == DES_EDE3_CBC {
            let iv = iv.try_into().map_err(|_| PKIXError::AlgorithmMismatch)?;
            return Ok(PasswordKeyWrap::PwriTDES(iv));
        }
        let kek_len = if *id == ID_AES128_CBC {
            16
        } else if *id == ID_AES192_CBC {
            24
        } else if *id == ID_AES256_CBC {
            32
        } else {
            return Err(PKIXError::AlgorithmMismatch);
        };
        let iv = iv.try_into().map_err(|_| PKIXError::AlgorithmMismatch)?;
        Ok(PasswordKeyWrap::PwriAES(kek_len, iv))
    }

    fn kek_len(&self) -> usize {
        match self {
            PasswordKeyWrap::AESWrap(len) | PasswordKeyWrap::PwriAES(len, _) => *len,
            PasswordKeyWrap::PwriTDES(_) => 24,
        }
    }

    /// Refuses a wrapped key of `wrapped_len` octets, which this form does not write, and
    /// an `out` too short to unwrap one in.
    fn check_lengths(&self, wrapped_len: usize, out: &mut [u8]) -> Result<(), PKIXError> {
        match self {
            PasswordKeyWrap::AESWrap(_) => {
                // RFC 3394 Section 2: "The only restriction the key wrap algorithm places
                // on n is that n be at least two", n being the key's 64-bit blocks, and the
                // wrapped key has one more.
                if wrapped_len < 24 || !wrapped_len.is_multiple_of(8) {
                    return Err(SymmetricCipherError::InvalidInputLength(
                        "an AES-wrapped key is three or more whole 64-bit blocks",
                    )
                    .into());
                }
                let key_len = wrapped_len - 8;
                if out.len() < key_len {
                    return Err(SymmetricCipherError::OutputBufferTooSmall(key_len).into());
                }
                Ok(())
            }
            PasswordKeyWrap::PwriAES(..) => pwri_kek_work::<16>(wrapped_len, out).map(|_| ()),
            PasswordKeyWrap::PwriTDES(_) => pwri_kek_work::<8>(wrapped_len, out).map(|_| ()),
        }
    }
}

impl<'k> PBKDF2KeyUnwrapper<'k> {
    /// An unwrapper over `password`, accepting up to [`DEFAULT_MAX_ITERATIONS`].
    pub const fn new(password: &'k Password) -> Self {
        PBKDF2KeyUnwrapper { password, max_iterations: DEFAULT_MAX_ITERATIONS }
    }

    /// Accepts up to `max_iterations`: the work a message may ask of this unwrapper.
    pub const fn with_max_iterations(mut self, max_iterations: u32) -> Self {
        self.max_iterations = max_iterations;
        self
    }

    /// Recovers the key `encrypted_key` holds, the three arguments being the fields of a
    /// `PasswordRecipientInfo`, into the front of `out`, which must be at least as long
    /// as `encrypted_key`; `out` is zeroized first and left so on every error. Returns
    /// the key's length.
    ///
    /// # Errors
    /// In the order they are looked for, nothing being derived from the password until
    /// the last:
    /// [`PKIXError::AlgorithmMismatch`] if the key derivation is not PBKDF2 with
    /// parameters, and [`PKIXError::ASN1`] if those do not decode, which an iteration
    /// count or a `keyLength` of 0 or out of range and a field that is not one of the four
    /// do not;
    /// [`PKIXError::NotAcceptedByPolicy`] for more iterations than the maximum;
    /// [`PKIXError::AlgorithmMismatch`] if anything else of either algorithm or its
    /// parameters is not one served;
    /// [`PKIXError::Cipher`] if `encrypted_key` is not a wrapped key's length
    /// ([`SymmetricCipherError::InvalidInputLength`]) or `out` is too short for it
    /// ([`SymmetricCipherError::OutputBufferTooSmall`]);
    /// [`PKIXError::Cipher`] if the key does not unwrap under this password, which a wrong
    /// password, a damaged key and, under `id-alg-PWRI-KEK`, a key shorter than 16 octets
    /// all report as [`SymmetricCipherError::DecryptionFailed`]. That is as far as they
    /// are told from the right password here: RFC 3211 Section 2.3.2 also refuses a length
    /// "not valid for the CEK algorithm", which this method is not told, so a key of
    /// another length is returned and is for the caller to refuse the same way, as the CMS
    /// readers do.
    pub fn unwrap_out(
        &self,
        key_derivation_algorithm: &AlgorithmIdentifier<'_>,
        key_encryption_algorithm: &AlgorithmIdentifier<'_>,
        encrypted_key: &[u8],
        out: &mut [u8],
    ) -> Result<usize, PKIXError> {
        zeroized_on_error(out, |out| {
            let kek = self.key_encryption_key(
                key_derivation_algorithm,
                key_encryption_algorithm,
                encrypted_key.len(),
                out,
            )?;
            match &kek {
                KeyEncryptionKey::AESWrap128(key) => aes_unwrap(key, encrypted_key, out),
                KeyEncryptionKey::AESWrap192(key) => aes_unwrap(key, encrypted_key, out),
                KeyEncryptionKey::AESWrap256(key) => aes_unwrap(key, encrypted_key, out),
                KeyEncryptionKey::PwriAES128(key, iv) => {
                    pwri_kek_unwrap(key, iv, encrypted_key, out)
                }
                KeyEncryptionKey::PwriAES192(key, iv) => {
                    pwri_kek_unwrap(key, iv, encrypted_key, out)
                }
                KeyEncryptionKey::PwriAES256(key, iv) => {
                    pwri_kek_unwrap(key, iv, encrypted_key, out)
                }
                KeyEncryptionKey::PwriTDES(key, iv) => pwri_kek_unwrap(key, iv, encrypted_key, out),
            }
        })
    }

    /// The key that unwraps a key of `wrapped_len` octets into `out`: what the two
    /// identifiers describe, derived from the password once everything that costs less
    /// than the derivation has been looked at.
    fn key_encryption_key(
        &self,
        kdf: &AlgorithmIdentifier<'_>,
        key_encryption_algorithm: &AlgorithmIdentifier<'_>,
        wrapped_len: usize,
        out: &mut [u8],
    ) -> Result<KeyEncryptionKey, PKIXError> {
        let derivation = self.derivation(kdf)?;
        let wrap = PasswordKeyWrap::named_by(key_encryption_algorithm)?;
        let kek_len = wrap.kek_len();
        const { assert!(MAX_MAC_LEN >= 32) };
        if derivation.key_length.is_some_and(|len| len as usize != kek_len) {
            return Err(PKIXError::AlgorithmMismatch);
        }
        wrap.check_lengths(wrapped_len, out)?;
        let dk = derivation.derive(self.password, kek_len)?;
        Ok(match wrap {
            PasswordKeyWrap::AESWrap(16) => KeyEncryptionKey::AESWrap128(
                AESKeyWrap::from_key_material_allow_weak(&typed(&dk)?)?,
            ),
            PasswordKeyWrap::AESWrap(24) => KeyEncryptionKey::AESWrap192(
                AESKeyWrap::from_key_material_allow_weak(&typed(&dk)?)?,
            ),
            PasswordKeyWrap::AESWrap(_) => KeyEncryptionKey::AESWrap256(
                AESKeyWrap::from_key_material_allow_weak(&typed(&dk)?)?,
            ),
            PasswordKeyWrap::PwriAES(16, iv) => KeyEncryptionKey::PwriAES128(
                FromKeyMaterial::from_key_material_allow_weak(&typed(&dk)?)?,
                iv,
            ),
            PasswordKeyWrap::PwriAES(24, iv) => KeyEncryptionKey::PwriAES192(
                FromKeyMaterial::from_key_material_allow_weak(&typed(&dk)?)?,
                iv,
            ),
            PasswordKeyWrap::PwriAES(_, iv) => KeyEncryptionKey::PwriAES256(
                FromKeyMaterial::from_key_material_allow_weak(&typed(&dk)?)?,
                iv,
            ),
            PasswordKeyWrap::PwriTDES(iv) => KeyEncryptionKey::PwriTDES(
                FromKeyMaterial::from_key_material_allow_weak(&typed(&dk)?)?,
                iv,
            ),
        })
    }

    /// The PBKDF2 `kdf` describes, if it is one served and within the iteration limit.
    fn derivation<'a>(&self, kdf: &AlgorithmIdentifier<'a>) -> Result<Derivation<'a>, PKIXError> {
        if kdf.algorithm != ID_PBKDF2 {
            return Err(PKIXError::AlgorithmMismatch);
        }
        let Some(AlgorithmParameters::Unknown(parameters)) = &kdf.parameters else {
            return Err(PKIXError::AlgorithmMismatch);
        };
        let parameters = parameters.decode_as::<PBKDF2_params<'a>>(&Config::BER)?;
        // The count is 1 or more as it was decoded ("iterationCount INTEGER (1..MAX)").
        let iterations = NonZeroU32::new(parameters.iteration_count)
            .filter(|count| count.get() <= self.max_iterations)
            .ok_or(PKIXError::NotAcceptedByPolicy)?;
        let PBKDF2Salt::Specified(salt) = &parameters.salt else {
            return Err(PKIXError::AlgorithmMismatch);
        };
        let prf = match &parameters.prf {
            // "prf AlgorithmIdentifier {{PBKDF2-PRFs}} DEFAULT algid-hmacWithSHA1" (RFC 8018
            // Appendix A.2).
            None => Prf::SHA1,
            Some(prf) if prf.algorithm == ID_HMAC_WITH_SHA1 => {
                if !matches!(prf.parameters, None | Some(AlgorithmParameters::Null(_))) {
                    return Err(PKIXError::AlgorithmMismatch);
                }
                Prf::SHA1
            }
            Some(prf) => Prf::SHA2(SHA2::hmac(prf)?),
        };
        Ok(Derivation { prf, salt: salt.as_bytes(), iterations, key_length: parameters.key_length })
    }
}

/// A password recipient's PBKDF2, as its parameters give it.
struct Derivation<'a> {
    prf: Prf,
    salt: &'a [u8],
    iterations: NonZeroU32,
    key_length: Option<u32>,
}

impl Derivation<'_> {
    /// `len` octets from `password`.
    fn derive(
        &self,
        password: &Password,
        len: usize,
    ) -> Result<KeyMaterial<MAX_MAC_LEN>, PKIXError> {
        let (salt, iterations) = (self.salt, self.iterations);
        match self.prf {
            Prf::SHA1 => pbkdf2_key::<SHA1>(password, salt, iterations, len),
            Prf::SHA2(SHA2::SHA224) => pbkdf2_key::<SHA224>(password, salt, iterations, len),
            Prf::SHA2(SHA2::SHA256) => pbkdf2_key::<SHA256>(password, salt, iterations, len),
            Prf::SHA2(SHA2::SHA384) => pbkdf2_key::<SHA384>(password, salt, iterations, len),
            Prf::SHA2(SHA2::SHA512) => pbkdf2_key::<SHA512>(password, salt, iterations, len),
        }
    }
}

/// A password recipient's key-encryption key, as the key of the key wrap it is for, with
/// the IV `id-alg-PWRI-KEK` names.
enum KeyEncryptionKey {
    AESWrap128(AESKeyWrap<16>),
    AESWrap192(AESKeyWrap<24>),
    AESWrap256(AESKeyWrap<32>),
    PwriAES128(AES128Key<CBC<Blocks>>, [u8; 16]),
    PwriAES192(AES192Key<CBC<Blocks>>, [u8; 16]),
    PwriAES256(AES256Key<CBC<Blocks>>, [u8; 16]),
    PwriTDES(TDES3Key<CBC<Blocks>>, [u8; 8]),
}

/// The derived key-encryption key `dk` as a cipher key of its length, at the strength `dk`
/// has: a password's, which is none.
fn typed<const KEK_LEN: usize>(
    dk: &KeyMaterial<MAX_MAC_LEN>,
) -> Result<KeyMaterial<KEK_LEN>, PKIXError> {
    let not_a_key = |e| PKIXError::Cipher(SymmetricCipherError::KeyMaterialError(e));
    let mut kek =
        KeyMaterial::<KEK_LEN>::from_bytes_as_type(dk.ref_to_bytes(), KeyType::SymmetricCipherKey)
            .map_err(not_a_key)?;
    kek.set_security_strength(dk.security_strength()).map_err(not_a_key)?;
    Ok(kek)
}

/// RFC 3565 Section 2.5: "The encryptedKey field MUST be the result of the AES key wrap
/// algorithm applied to the AES CEK value."
fn aes_unwrap<const KEK_LEN: usize>(
    key_wrap: &AESKeyWrap<KEK_LEN>,
    wrapped: &[u8],
    out: &mut [u8],
) -> Result<usize, PKIXError>
where
    AESAlgorithm<KEK_LEN>: AESKeyLen<KEK_LEN>,
{
    let identifier = KeyWrapper::algorithm_identifier(key_wrap);
    key_wrap.unwrap_out(&identifier, wrapped, out)
}

/// The shortest content-encryption key `id-alg-PWRI-KEK` is taken to hold here, a 128-bit
/// one. RFC 3211 Section 2.3.2 has "the minimum allowed key size (usually 5 bytes for
/// 40-bit keys)".
const PWRI_KEK_MIN_KEY_LEN: usize = 16;

/// The longest content-encryption key `id-alg-PWRI-KEK` holds: its length is "a one-byte
/// count".
const PWRI_KEK_MAX_KEY_LEN: usize = 255;

/// AES's block length, the KEK block length of the `id-alg-PWRI-KEK` written here.
const PWRI_KEK_BLOCK_LEN: usize = 16;

/// The longest formatted key: the count, the check value and the key, to whole blocks.
const PWRI_KEK_MAX_FORMATTED_LEN: usize = pwri_kek_wrapped_len(PWRI_KEK_MAX_KEY_LEN);

/// The length of an `id-alg-PWRI-KEK` key of `key_len` octets under AES, formatted and so
/// wrapped. RFC 3211 Section 2.3.1: "Enough random padding data to make the CEK data block
/// a multiple of the KEK block length and at least two KEK cipher blocks long", which the
/// count, the check value and a key of the least length written already are.
const fn pwri_kek_wrapped_len(key_len: usize) -> usize {
    (4 + key_len).next_multiple_of(PWRI_KEK_BLOCK_LEN)
}

const _: () = assert!(pwri_kek_wrapped_len(PWRI_KEK_MIN_KEY_LEN) >= 2 * PWRI_KEK_BLOCK_LEN);

/// RFC 3211 Section 2.3.1, the key wrap of `id-alg-PWRI-KEK`, over AES in CBC under `kek`:
/// `cek` wrapped into the front of `out`, with the IV `kek` drew from `rng` for it and the
/// length written. The padding is `rng`'s too.
fn pwri_kek_wrap<K, const KEK_LEN: usize>(
    kek: &K,
    rng: &mut dyn RNG,
    cek: &[u8],
    out: &mut [u8],
) -> Result<([u8; PWRI_KEK_BLOCK_LEN], usize), PKIXError>
where
    K: BlockEncryptionKey<KEK_LEN, PWRI_KEK_BLOCK_LEN, PWRI_KEK_BLOCK_LEN>,
{
    // A key the unwrap here refuses as too short is not written, nor one whose length the
    // count cannot hold.
    let count = u8::try_from(cek.len())
        .ok()
        .filter(|count| usize::from(*count) >= PWRI_KEK_MIN_KEY_LEN)
        .ok_or(SymmetricCipherError::InvalidInputLength("a PWRI-KEK key is of 16 to 255 octets"))?;
    let len = pwri_kek_wrapped_len(cek.len());
    let out = out.get_mut(..len).ok_or(SymmetricCipherError::OutputBufferTooSmall(len))?;

    // The formatted key and its first encryption are held where they are wiped, and only
    // the second encryption leaves.
    let mut formatted = Secret::<[u8; PWRI_KEK_MAX_FORMATTED_LEN]>::new();
    let work = formatted.get_mut(..len).unwrap_or_default();
    // "CEK byte count || check value || CEK || padding (if required)"
    let mut octets = work.iter_mut();
    // "1. A one-byte count of the number of bytes in the CEK."
    if let Some(at) = octets.next() {
        *at = count;
    }
    // "2. A check value containing the bitwise complement of the first three bytes of the
    // CEK."
    for (first, at) in cek.iter().take(3).zip(octets.by_ref()) {
        *at = !*first;
    }
    // "3. The CEK."
    for (octet, at) in cek.iter().zip(octets.by_ref()) {
        *at = *octet;
    }
    // "4. Enough random padding data to make the CEK data block a multiple of the KEK
    // block length and at least two KEK cipher blocks long".
    rng.next_bytes_exact_out(octets.into_slice()).map_err(SymmetricCipherError::RNGError)?;

    let (blocks, _) = work.as_chunks_mut::<PWRI_KEK_BLOCK_LEN>();
    let (iv, mut encryptor) = kek.create_encryptor(rng)?;
    // "1. Encrypt the padded key using the KEK."
    encryptor.do_encrypt_blocks_inplace(blocks)?;
    // "2. Without resetting the IV (that is, using the last ciphertext block as the IV),
    // encrypt the encrypted padded key a second time." The encryptor goes on from the
    // last block it wrote, so that is its second call.
    encryptor.do_encrypt_blocks_inplace(blocks)?;
    out.copy_from_slice(work);
    Ok((iv, len))
}

/// The front of `out` that an `id-alg-PWRI-KEK` key of `wrapped_len` octets is unwrapped
/// in, under a cipher with blocks of `B` octets. RFC 3211 Section 2.3.1: the formatted
/// key is "a multiple of the KEK block length and at least two KEK cipher blocks long".
fn pwri_kek_work<const B: usize>(
    wrapped_len: usize,
    out: &mut [u8],
) -> Result<&mut [u8], PKIXError> {
    if wrapped_len < 2 * B || !wrapped_len.is_multiple_of(B) {
        return Err(SymmetricCipherError::InvalidInputLength(
            "a PWRI-KEK wrapped key is two or more whole blocks",
        )
        .into());
    }
    out.get_mut(..wrapped_len)
        .ok_or(PKIXError::Cipher(SymmetricCipherError::OutputBufferTooSmall(wrapped_len)))
}

/// RFC 3211 Section 2.3.2, the key unwrap of `id-alg-PWRI-KEK`, over CBC decryption under
/// `key` with blocks of `B` octets: the key is written to the front of `out`, which must
/// hold `wrapped`.
fn pwri_kek_unwrap<K, const KEY_LEN: usize, const B: usize>(
    key: &K,
    iv: &[u8; B],
    wrapped: &[u8],
    out: &mut [u8],
) -> Result<usize, PKIXError>
where
    K: BlockDecryptionKey<KEY_LEN, B, B>,
{
    let len = wrapped.len();
    let work = pwri_kek_work::<B>(len, out)?;
    work.copy_from_slice(wrapped);
    let (head, last) = work.split_at_mut(len - B);
    // "1. Using the n-1'th ciphertext block as the IV, decrypt the n'th ciphertext block."
    let mut block_iv = Secret::<[u8; B]>::new();
    block_iv.copy_from_slice(head.get(len - 2 * B..).unwrap_or_default());
    key.decrypt_inplace(&block_iv, last)?;
    // "2. Using the decrypted n'th ciphertext block as the IV, decrypt the 1st ... n-1'th
    // ciphertext blocks. This strips the outer layer of encryption."
    block_iv.copy_from_slice(last);
    key.decrypt_inplace(&block_iv, head)?;
    // "3. Decrypt the inner layer of encryption using the KEK", under the IV of the
    // parameters.
    key.decrypt_inplace(iv, work)?;

    // The formatted block is "CEK byte count || check value || CEK || padding", and two
    // blocks are at least 16 octets.
    let [count, check_0, check_1, check_2, key_0, key_1, key_2, ..] = &*work else {
        return Err(SymmetricCipherError::DecryptionFailed.into());
    };
    // What is compared is of the decrypted key, and is held where it is wiped.
    let mut compared = Secret::<[i32; 3]>::new();
    let [len_read, check, first] = &mut *compared;
    *len_read = i32::from(*count);
    *check = i32::from_be_bytes([0, !*check_0, !*check_1, !*check_2]);
    *first = i32::from_be_bytes([0, *key_0, *key_1, *key_2]);
    // "1a. If the CEK byte count is less than the minimum allowed key size ... or greater
    // than the wrapped CEK length ..., the KEK was invalid. 1b. If the bitwise complement
    // of the key check value doesn't match the first three bytes of the key, the KEK was
    // invalid." Both are found in one step, without a branch on what was decrypted.
    let longest = i32::try_from(len - 4).unwrap_or(i32::MAX);
    let valid = Condition::<i32>::is_equal(*check, *first)
        & Condition::<i32>::is_within_range(*len_read, PWRI_KEK_MIN_KEY_LEN as i32, longest);
    if !valid.to_bool() {
        return Err(SymmetricCipherError::DecryptionFailed.into());
    }
    // The length is the caller's to know once the key is.
    let key_len = usize::from(*count);
    work.copy_within(4..4 + key_len, 0);
    work.get_mut(key_len..).unwrap_or_default().fill(0);
    Ok(key_len)
}

/// The decryptor `scheme` names under the derived key `dk`, at the strength `dk` has.
fn decryptor<'k>(
    provider: &'k AESInputDecryptorProvider,
    scheme: &AlgorithmIdentifier<'_>,
    dk: &'k KeyMaterial<MAX_MAC_LEN>,
) -> Result<AESInputDecryptor<'k>, PKIXError> {
    Ok(provider.get(scheme, dk.ref_to_bytes())?.with_key_strength(dk.security_strength()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::operator::OutputEncryptor;
    use crate::operator::mac::MIN_ITERATIONS;
    use bouncycastle_core::key_material::KeyType;
    use bouncycastle_core::security_strength::SecurityStrength;
    use bouncycastle_digest::sha2::SHA256;
    use bouncycastle_rng::DefaultRNG;

    /// The content-encryption key derived from a password claims no strength on either side.
    #[test]
    fn a_password_derived_content_key_claims_no_strength() {
        let password = Password::from_bytes(&[0x70; 32]).unwrap();
        let iterations = NonZeroU32::new(MIN_ITERATIONS).unwrap();
        let mut rng = DefaultRNG::default();
        let mut scratch = [0u8; 256];
        let encryptor = PBES2Encryptor::<SHA256, 32>::new(
            &password, &[7; 16], MIN_ITERATIONS, &mut rng, &mut scratch,
        )
        .unwrap();
        assert_eq!(encryptor.cipher.key_strength(), SecurityStrength::None);

        let dk = pbkdf2_key::<SHA256>(&password, &[7; 16], iterations, 32).unwrap();
        assert_eq!(dk.security_strength(), SecurityStrength::None);
        assert_eq!(dk.key_type(), KeyType::Unknown);
        // PBKDF2 under HMAC with SHA-256, 100 iterations, as OpenSSL 3.0.13 computes it.
        assert_eq!(
            dk.ref_to_bytes(),
            [
                0x1A, 0x47, 0xA0, 0xDD, 0x2B, 0x98, 0xED, 0x0A, 0xD9, 0x00, 0x14, 0x79, 0x24, 0x78,
                0x7F, 0x76, 0x77, 0x9E, 0xCC, 0xDC, 0x13, 0xB6, 0x5F, 0x2C, 0xE9, 0x3E, 0xD8, 0x78,
                0x20, 0x0A, 0x48, 0x71,
            ]
        );
        let provider = AESInputDecryptorProvider::new();
        let scheme = encryptor.cipher.algorithm_identifier();
        let decryptor = decryptor(&provider, &scheme, &dk).unwrap();
        assert_eq!(decryptor.key_strength(), SecurityStrength::None);
    }

    /// A password recipient's key-encryption key claims no strength, as derived and as the
    /// key of either form of key wrap.
    #[test]
    fn a_password_derived_key_encryption_key_claims_no_strength() {
        use bouncycastle_core::symmetric_key::KeyStrength;

        let password = Password::from_bytes(&[0x70; 32]).unwrap();
        let parameters = PBKDF2_params {
            salt: PBKDF2Salt::Specified(OctetString::new(&[7; 16])),
            iteration_count: 2,
            key_length: None,
            prf: None,
        };
        let mut scratch = [0u8; 64];
        let kdf = identifier_in(ID_PBKDF2, &parameters, &mut scratch).unwrap();
        let unwrapper = PBKDF2KeyUnwrapper::new(&password);
        let dk = unwrapper.derivation(&kdf).unwrap().derive(&password, 32).unwrap();
        assert_eq!(dk.security_strength(), SecurityStrength::None);
        assert_eq!(dk.key_type(), KeyType::Unknown);
        // PBKDF2 under HMAC with SHA-1, 2 iterations, as OpenSSL 3.0.13 computes it.
        const KEK: [u8; 32] = [
            0xF1, 0x7A, 0x12, 0xD1, 0xD5, 0xA2, 0x7B, 0x0F, 0x3F, 0xA7, 0x48, 0xFB, 0x17, 0x95,
            0x44, 0x1F, 0x94, 0x71, 0x3F, 0xB7, 0x1B, 0xDE, 0xE9, 0xB2, 0x02, 0x5A, 0xB7, 0x3F,
            0xCC, 0x4D, 0xA8, 0x8B,
        ];
        assert_eq!(dk.ref_to_bytes(), KEK);

        let kek = typed::<32>(&dk).unwrap();
        assert_eq!(kek.security_strength(), SecurityStrength::None);
        assert_eq!(kek.key_type(), KeyType::SymmetricCipherKey);
        assert_eq!(kek.ref_to_bytes(), KEK);
        let key_wrap = AESKeyWrap::<32>::from_key_material_allow_weak(&kek).unwrap();
        assert_eq!(key_wrap.security_strength(), SecurityStrength::None);
        let key = AES256Key::<CBC<Blocks>>::from_key_material_allow_weak(&kek).unwrap();
        assert_eq!(key.security_strength(), SecurityStrength::None);
        let dk = unwrapper.derivation(&kdf).unwrap().derive(&password, 24).unwrap();
        assert_eq!(dk.ref_to_bytes(), &KEK[..24]);
        let key = TDES3Key::<CBC<Blocks>>::from_key_material_allow_weak(&typed(&dk).unwrap());
        assert_eq!(key.unwrap().security_strength(), SecurityStrength::None);
    }

    /// The key of each form of key wrap claims no strength as `unwrap_out` makes it.
    #[test]
    fn the_key_a_password_recipient_is_unwrapped_with_claims_no_strength() {
        use bouncycastle_core::symmetric_key::KeyStrength;

        /// Which form `key` is of, and the strength it reports.
        fn form(key: &KeyEncryptionKey) -> (&'static str, SecurityStrength) {
            match key {
                KeyEncryptionKey::AESWrap128(key) => ("AESWrap128", key.security_strength()),
                KeyEncryptionKey::AESWrap192(key) => ("AESWrap192", key.security_strength()),
                KeyEncryptionKey::AESWrap256(key) => ("AESWrap256", key.security_strength()),
                KeyEncryptionKey::PwriAES128(key, _) => ("PwriAES128", key.security_strength()),
                KeyEncryptionKey::PwriAES192(key, _) => ("PwriAES192", key.security_strength()),
                KeyEncryptionKey::PwriAES256(key, _) => ("PwriAES256", key.security_strength()),
                KeyEncryptionKey::PwriTDES(key, _) => ("PwriTDES", key.security_strength()),
            }
        }

        let password = Password::from_bytes(&[0x70; 32]).unwrap();
        let unwrapper = PBKDF2KeyUnwrapper::new(&password);
        let parameters = PBKDF2_params {
            salt: PBKDF2Salt::Specified(OctetString::new(&[7; 16])),
            iteration_count: 2,
            key_length: None,
            prf: None,
        };
        let mut scratch = [0u8; 64];
        let kdf = identifier_in(ID_PBKDF2, &parameters, &mut scratch).unwrap();
        let mut out = [0u8; 32];
        for (wrap, named) in [
            (ID_AES128_WRAP, "AESWrap128"),
            (ID_AES192_WRAP, "AESWrap192"),
            (ID_AES256_WRAP, "AESWrap256"),
        ] {
            let wrap = AlgorithmIdentifier::new(wrap);
            let key = unwrapper.key_encryption_key(&kdf, &wrap, 32, &mut out).unwrap();
            assert_eq!(form(&key), (named, SecurityStrength::None));
        }
        for (cipher, iv, named) in [
            (ID_AES128_CBC, &[0u8; 16][..], "PwriAES128"),
            (ID_AES192_CBC, &[0; 16], "PwriAES192"),
            (ID_AES256_CBC, &[0; 16], "PwriAES256"),
            (DES_EDE3_CBC, &[0; 8], "PwriTDES"),
        ] {
            let (mut inner, mut outer) = ([0u8; 32], [0u8; 64]);
            let cipher = identifier_in(cipher, &OctetString::new(iv), &mut inner).unwrap();
            let wrap = identifier_in(ID_ALG_PWRI_KEK, &cipher, &mut outer).unwrap();
            let key = unwrapper.key_encryption_key(&kdf, &wrap, 32, &mut out).unwrap();
            assert_eq!(form(&key), (named, SecurityStrength::None));
        }
    }
    /// The key-encryption key either wrapper makes claims no strength, at each length.
    #[test]
    fn the_key_a_password_recipient_is_wrapped_with_claims_no_strength() {
        use bouncycastle_core::symmetric_key::KeyStrength;

        fn pwri_kek<const KEK_LEN: usize>(password: &Password) -> (usize, SecurityStrength)
        where
            AESAlgorithm<KEK_LEN>: AESKeyLen<KEK_LEN>,
        {
            let mut scratch = [0u8; 64];
            let wrapper = PBKDF2_PWRI_KEKKeyWrapper::<SHA256, KEK_LEN>::new(
                password, &[7; 16], MIN_ITERATIONS, &mut scratch,
            )
            .unwrap();
            match &wrapper.kek {
                PwriAESKey::AES128(key) => (16, key.security_strength()),
                PwriAESKey::AES192(key) => (24, key.security_strength()),
                PwriAESKey::AES256(key) => (32, key.security_strength()),
            }
        }

        fn aes_wrap<const KEK_LEN: usize>(password: &Password) -> SecurityStrength
        where
            AESAlgorithm<KEK_LEN>: AESKeyLen<KEK_LEN>,
        {
            let mut scratch = [0u8; 64];
            PBKDF2_AESKeyWrapper::<SHA256, KEK_LEN>::new(
                password, &[7; 16], MIN_ITERATIONS, &mut scratch,
            )
            .unwrap()
            .key_wrap
            .security_strength()
        }

        let password = Password::from_bytes(&[0x70; 32]).unwrap();
        assert_eq!(pwri_kek::<16>(&password), (16, SecurityStrength::None));
        assert_eq!(pwri_kek::<24>(&password), (24, SecurityStrength::None));
        assert_eq!(pwri_kek::<32>(&password), (32, SecurityStrength::None));
        assert_eq!(aes_wrap::<16>(&password), SecurityStrength::None);
        assert_eq!(aes_wrap::<24>(&password), SecurityStrength::None);
        assert_eq!(aes_wrap::<32>(&password), SecurityStrength::None);
    }

    /// An output shorter than the wrapped key is refused by either wrapper with the length
    /// it wants, and left zeroized; one of that length is filled.
    #[test]
    fn a_wrapper_refuses_an_output_too_short_for_the_wrapped_key() {
        use sealed::PasswordWrap;

        let password = Password::from_bytes(b"secret").unwrap();
        let (mut rng, mut pwri_scratch, mut wrap_scratch) =
            (DefaultRNG::default(), [0u8; 64], [0u8; 64]);
        let pwri = PBKDF2_PWRI_KEKKeyWrapper::<SHA256, 16>::new(
            &password, &[7; 16], MIN_ITERATIONS, &mut pwri_scratch,
        )
        .unwrap();
        let aes_wrap = PBKDF2_AESKeyWrapper::<SHA256, 16>::new(
            &password, &[7; 16], MIN_ITERATIONS, &mut wrap_scratch,
        )
        .unwrap();
        let mut parameters = [0u8; KEY_ENCRYPTION_PARAMETERS_LEN];
        // 4 + key_len to whole blocks, and two at least; key_len + 8.
        for (key_len, pwri_len, aes_wrap_len) in [(16, 32, 24), (24, 32, 32), (32, 48, 40)] {
            let key = [0x42u8; 32];
            let key = &key[..key_len];
            for (wrapper, len) in
                [(&pwri as &dyn DynWrap, pwri_len), (&aes_wrap as &dyn DynWrap, aes_wrap_len)]
            {
                let mut out = [0xAAu8; 64];
                let short = &mut out[..len - 1];
                assert_eq!(
                    wrapper.wrap(key, &mut rng, &mut parameters, short),
                    Err(PKIXError::Cipher(SymmetricCipherError::OutputBufferTooSmall(len)))
                );
                assert_eq!(short, &[0u8; 64][..len - 1]);
                assert_eq!(wrapper.wrap(key, &mut rng, &mut parameters, &mut out), Ok(len));
                assert!(out[len..].iter().all(|b| *b == 0));
                assert!(out[..len].iter().any(|b| *b != 0));
            }
        }

        /// [`PasswordWrap::wrap_out`]'s length, of either wrapper.
        trait DynWrap {
            fn wrap(
                &self,
                key: &[u8],
                rng: &mut dyn RNG,
                parameters: &mut [u8; KEY_ENCRYPTION_PARAMETERS_LEN],
                out: &mut [u8],
            ) -> Result<usize, PKIXError>;
        }
        impl<W: PasswordWrap> DynWrap for W {
            fn wrap(
                &self,
                key: &[u8],
                rng: &mut dyn RNG,
                parameters: &mut [u8; KEY_ENCRYPTION_PARAMETERS_LEN],
                out: &mut [u8],
            ) -> Result<usize, PKIXError> {
                self.wrap_out(rng, key, parameters, out).map(|(_, len)| len)
            }
        }
    }
}
