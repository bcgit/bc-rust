//! Encryption under a password: [`PBES2Encryptor`], [`PBES2ScryptEncryptor`] and
//! [`PBES2Decryptor`] are the [`PasswordEncryptor`]s and the [`PasswordDecryptor`] for PBES2
//! (RFC 8018 Section 6.2). The key is PBKDF2's under HMAC over SHA-2 or SHA3-512, or
//! over SHA-1 in what is read, or scrypt's (RFC 7914); the cipher is AES in CBC, in CCM (RFC 5084) or as the key wrap with
//! padding (RFC 5649). A CMS password recipient (RFC 5652 Section 6.2.4) is given the
//! content-encryption key by a [`PBKDF2_PWRI_KEKKeyWrapper`] or a [`PBKDF2_AESKeyWrapper`],
//! and recovers it with a [`PBKDF2KeyUnwrapper`].
//!
//! # 🚨 Security Considerations 🚨
//!
//! Encryption under a password is as strong as the password: anyone who holds the
//! ciphertext can test guesses offline, at the cost the iteration count or scrypt's
//! parameters set. Use a salt drawn afresh from an RNG and as much work as the reader will
//! bear.
//!
//! Where `bouncycastle-digest` is built with its `fips` feature, what protects (the encryptors
//! and key wrappers here, and the MAC calculators of [`mac`](super::mac)) refuses a
//! password of fewer than 14 octets with [`PKIXError::KDF`]; what reads (the decryptor, the
//! unwrapper and the MAC verifier) takes one of any length, since the data exists.
//!
//! CBC gives no integrity. A wrong password or an altered ciphertext is usually reported
//! as a padding failure, but about one time in 256 it is not, and the output is then
//! garbage that the caller must not take for the value; nor should a padding failure be
//! reported to whoever supplied the ciphertext in a way they can measure. A structure that
//! needs integrity carries its own (a PKCS #12 file's MAC), or is encrypted in CCM or under
//! the key wrap with padding, which report a wrong password and an altered ciphertext alike
//! as [`SymmetricCipherError::DecryptionFailed`]. Their integrity is the password's too:
//! whoever can guess it can write a ciphertext that opens.
//!
//! CCM is written with a nonce of 12 octets and a tag of 8, which is what Bouncy Castle's
//! BCFKS key store writes and so what its readers take; a forgery against 64 bits costs
//! more than guessing a password does. It is read with that nonce length and a tag of 8,
//! 12 (RFC 5084's default) or 16 octets: the other lengths RFC 5084 allows are refused
//! rather than each compiled in for no known writer.
//!
//! The parameters a decryptor works from are the message's own, and so are an attacker's
//! to choose: [`PBES2Decryptor`] refuses an iteration count above its limit and scrypt
//! parameters above its limits on work and memory, before anything is derived, which
//! bounds what one message can ask for.

use core::cell::Cell;
use core::marker::PhantomData;
use core::num::NonZeroU32;

use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::symmetric_key::{
    AEADDeclaredDecryptionKey, AEADDeclaredEncryptionKey, BlockDecryptionKey, BlockEncryptionKey,
    FromKeyMaterial, KeyUnwrappingKey, KeyWrappingKey,
};
use bouncycastle_core::traits::{BlockCipherEncryptor, RNG, RNGExt};
use bouncycastle_digest::scrypt::hazmat::derive_key_allow_weak_with_memory_out;
use bouncycastle_digest::scrypt::{Scrypt, ScryptParams};
use bouncycastle_digest::sha1::SHA1;
use bouncycastle_symmetric::aes::{AES128Key, AES192Key, AES256Key};
use bouncycastle_symmetric::modes::{Blocks, CBC};
use bouncycastle_symmetric::tdes::TDES3Key;
use bouncycastle_utils::ct::Condition;
use bouncycastle_utils::secret::Secret;

use crate::PKIXError;
#[cfg(feature = "alloc")]
use crate::asn1::{Any, Encode, Tag, encode_to_slice, header_len};
use crate::asn1::{Asn1, Config, OID, OctetString, oid};
use crate::operator::aes::{
    AESAlgorithm, AESInputDecryptor, AESInputDecryptorProvider, AESKeyLen, AESKeyWrap, AESMode,
    AESOutputEncryptor,
};
use crate::operator::mac::{
    DEFAULT_MAX_ITERATIONS, ID_HMAC_WITH_SHA1, ID_PBKDF2, MACHash, MAX_MAC_LEN, MIN_ITERATIONS,
    NamedHash, PBKDF2_params, PBKDF2AlgorithmIdentifier, PBKDF2Salt, creation_iterations,
    hmac_identifier, identifier_in, pbkdf2_key, pbkdf2_key_allow_weak, pbkdf2_key_from_octets,
};
use crate::operator::oid::{
    DES_EDE3_CBC, ID_AES128_CBC, ID_AES128_CCM, ID_AES128_WRAP, ID_AES128_WRAP_PAD, ID_AES192_CBC,
    ID_AES192_CCM, ID_AES192_WRAP, ID_AES192_WRAP_PAD, ID_AES256_CBC, ID_AES256_CCM,
    ID_AES256_WRAP, ID_AES256_WRAP_PAD, ID_ALG_PWRI_KEK,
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
    /// The key derivation function: `id-PBKDF2` with [`PBKDF2_params`], or [`ID_SCRYPT`] with
    /// [`scrypt_params`].
    pub key_derivation_func: AlgorithmIdentifier<'a>,
    /// "The underlying encryption scheme", with its parameters.
    pub encryption_scheme: AlgorithmIdentifier<'a>,
}

/// [`PBES2_params`] as an encryptor writes them with PBKDF2, whose parameters are in their
/// own type.
#[derive(Asn1)]
struct PBES2WithPBKDF2<'a> {
    key_derivation_func: PBKDF2AlgorithmIdentifier<'a>,
    encryption_scheme: AlgorithmIdentifier<'a>,
}

/// [`PBES2_params`] as an encryptor writes them with scrypt.
#[derive(Asn1)]
struct PBES2WithScrypt<'a> {
    key_derivation_func: ScryptAlgorithmIdentifier<'a>,
    encryption_scheme: AlgorithmIdentifier<'a>,
}

/// An `AlgorithmIdentifier` whose parameters are [`scrypt_params`].
#[derive(Asn1)]
struct ScryptAlgorithmIdentifier<'a> {
    algorithm: OID<'a>,
    parameters: scrypt_params<'a>,
}

/// `id-scrypt ::= { 1 3 6 1 4 1 11591 4 11 }` (RFC 7914 Section 7), which "can be used where
/// id-PBKDF2 is used, with scrypt-params corresponding to PBKDF2-params".
pub const ID_SCRYPT: OID<'static> = oid!("1.3.6.1.4.1.11591.4.11");

/// `scrypt-params ::= SEQUENCE { salt OCTET STRING, costParameter INTEGER (1..MAX), blockSize
/// INTEGER (1..MAX), parallelizationParameter INTEGER (1..MAX), keyLength INTEGER (1..MAX)
/// OPTIONAL }` (RFC 7914 Section 7).
#[derive(Asn1, Clone, Debug, PartialEq, Eq)]
#[allow(non_camel_case_types)]
pub struct scrypt_params<'a> {
    /// The salt.
    pub salt: OctetString<'a>,
    /// "The CPU/Memory cost parameter N".
    #[asn1(constraint = "1..MAX")]
    pub cost_parameter: u64,
    /// "The block size parameter r".
    #[asn1(constraint = "1..MAX")]
    pub block_size: u32,
    /// "The parallelization parameter", p.
    #[asn1(constraint = "1..MAX")]
    pub parallelization_parameter: u32,
    /// "The length in octets of the derived key".
    #[asn1(constraint = "1..MAX")]
    pub key_length: Option<u32>,
}

/// `CCMParameters ::= SEQUENCE { aes-nonce OCTET STRING (SIZE(7..13)), aes-ICVlen
/// AES-CCM-ICVlen DEFAULT 12 }`, with `AES-CCM-ICVlen ::= INTEGER (4 | 6 | 8 | 10 | 12 | 14 |
/// 16)` (RFC 5084 Section 3.1).
#[derive(Asn1)]
struct CCMParameters<'a> {
    aes_nonce: OctetString<'a>,
    #[asn1(default = 12)]
    aes_icv_len: u8,
}

/// The nonce length CCM is written with and read with, in octets.
const CCM_NONCE_LEN: usize = 12;
/// The tag length CCM is written with, in octets.
const CCM_TAG_LEN: usize = 8;
/// Room for [`CCMParameters`] with a nonce of [`CCM_NONCE_LEN`].
const CCM_PARAMS_LEN: usize = 24;

type CCMKey<const N: usize, const TAG_LEN: usize> =
    <AESAlgorithm<N> as AESKeyLen<N>>::Ccm<CCM_NONCE_LEN, TAG_LEN>;
type KWPKey<const N: usize> = <AESAlgorithm<N> as AESKeyLen<N>>::WrapPad;

/// The cipher of a PBES2 encryptor, keyed.
enum Cipher<const KEY_LEN: usize> {
    Cbc(AESOutputEncryptor<KEY_LEN>),
    Ccm { key: KeyMaterial<KEY_LEN>, nonce: [u8; CCM_NONCE_LEN] },
    Kwp(KeyMaterial<KEY_LEN>),
}

impl<const KEY_LEN: usize> Cipher<KEY_LEN>
where
    AESAlgorithm<KEY_LEN>: AESKeyLen<KEY_LEN>,
{
    fn cbc(dk: &KeyMaterial<MAX_MAC_LEN>, rng: &mut dyn RNG) -> Result<Self, PKIXError> {
        Ok(Cipher::Cbc(AESOutputEncryptor::from_key_bytes(
            AESMode::CBC,
            dk.ref_to_bytes(),
            dk.security_strength(),
            rng,
        )?))
    }

    fn ccm(dk: &KeyMaterial<MAX_MAC_LEN>, rng: &mut dyn RNG) -> Result<Self, PKIXError> {
        let nonce: [u8; CCM_NONCE_LEN] = rng
            .next_array()
            .map_err(|_| PKIXError::Cipher(SymmetricCipherError::GenericError("the RNG failed")))?;
        Ok(Cipher::Ccm { key: typed(dk)?, nonce })
    }

    fn kwp(dk: &KeyMaterial<MAX_MAC_LEN>) -> Result<Self, PKIXError> {
        Ok(Cipher::Kwp(typed(dk)?))
    }

    /// The `encryptionScheme`, its parameters in `params` where it is CCM.
    fn identifier<'p>(
        &'p self,
        params: &'p mut [u8; CCM_PARAMS_LEN],
    ) -> Result<AlgorithmIdentifier<'p>, PKIXError> {
        match self {
            Cipher::Cbc(cipher) => Ok(cipher.algorithm_identifier()),
            Cipher::Ccm { nonce, .. } => {
                let parameters = CCMParameters {
                    aes_nonce: OctetString::new(nonce),
                    aes_icv_len: CCM_TAG_LEN as u8,
                };
                identifier_in(
                    <AESAlgorithm<KEY_LEN> as AESKeyLen<KEY_LEN>>::CCM,
                    &parameters,
                    params,
                )
            }
            // RFC 5649 Section 5: "the AlgorithmIdentifier parameter field MUST be absent".
            Cipher::Kwp(_) => Ok(AlgorithmIdentifier::new(
                <AESAlgorithm<KEY_LEN> as AESKeyLen<KEY_LEN>>::WRAP_PAD,
            )),
        }
    }

    fn encrypted_len(&self, plaintext_len: usize) -> usize {
        match self {
            Cipher::Cbc(cipher) => cipher.encrypted_len(plaintext_len),
            Cipher::Ccm { .. } => plaintext_len.saturating_add(CCM_TAG_LEN),
            // RFC 5649 Section 4.1: the plaintext padded to a multiple of eight octets, after
            // the eight of the alternative initial value.
            Cipher::Kwp(_) => plaintext_len.div_ceil(8).saturating_mul(8).saturating_add(8),
        }
    }

    fn encrypt_out(self, plaintext: &[u8], out: &mut [u8]) -> Result<usize, PKIXError> {
        match self {
            Cipher::Cbc(cipher) => cipher.encrypt_out(plaintext, out),
            // The key is taken at the strength it has: one derived from a password has none.
            Cipher::Ccm { key, nonce } => {
                let key = CCMKey::<KEY_LEN, CCM_TAG_LEN>::from_key_material_allow_weak(&key)?;
                Ok(key.encrypt_nonce_out(&nonce, &[], plaintext, out)?)
            }
            Cipher::Kwp(key) => {
                let key = KWPKey::<KEY_LEN>::from_key_material_allow_weak(&key)?;
                Ok(key.wrap_out(plaintext, out)?)
            }
        }
    }
}

/// A [`PasswordEncryptor`] for PBES2 (RFC 8018 Section 6.2.1): the key is PBKDF2's under
/// HMAC over `H`, and the cipher AES with a `KEY_LEN`-octet key, in the mode of the
/// constructor: CBC ([`new`](Self::new)), CCM ([`new_ccm`](Self::new_ccm)) or the key wrap
/// with padding ([`new_kwp`](Self::new_kwp)).
pub struct PBES2Encryptor<'s, H: MACHash, const KEY_LEN: usize> {
    algorithm: AlgorithmIdentifier<'s>,
    cipher: Cipher<KEY_LEN>,
    _hash: PhantomData<H>,
}

impl<'s, H: MACHash, const KEY_LEN: usize> PBES2Encryptor<'s, H, KEY_LEN>
where
    AESAlgorithm<KEY_LEN>: AESKeyLen<KEY_LEN>,
{
    /// An encryptor in CBC, keyed from `password` with `salt` and `iterations` of PBKDF2,
    /// its IV from `rng`. The parameters are encoded into `scratch`, which must hold them:
    /// [`params_scratch_len`](crate::operator::mac::params_scratch_len) of the salt's length serves.
    /// `scratch` is borrowed for as long as the encryptor lives, so once a builder has
    /// taken the encryptor the same buffer serves the next: one is enough for a loop.
    ///
    /// # Errors
    /// [`PKIXError::InvalidForCreation`] for fewer than [`MIN_ITERATIONS`], zero included,
    /// [`PKIXError::KDF`] if the derivation refuses, [`PKIXError::Cipher`] if `rng` fails,
    /// and [`PKIXError::ASN1`] if `scratch` is too small.
    pub fn new(
        password: &Password,
        salt: &[u8],
        iterations: u32,
        rng: &mut dyn RNG,
        scratch: &'s mut [u8],
    ) -> Result<Self, PKIXError> {
        Self::keyed(password.octets(), salt, iterations, scratch, |dk| Cipher::cbc(dk, rng))
    }

    /// [`new`](Self::new) in CCM, as `id-aes*-CCM` with `CCMParameters` (RFC 5084 Section
    /// 3.1): a nonce of 12 octets from `rng` and a tag of 8, which follows the ciphertext.
    /// The plaintext may be up to `2^24 - 1` octets.
    ///
    /// # Errors
    /// As [`new`](Self::new).
    pub fn new_ccm(
        password: &Password,
        salt: &[u8],
        iterations: u32,
        rng: &mut dyn RNG,
        scratch: &'s mut [u8],
    ) -> Result<Self, PKIXError> {
        Self::keyed(password.octets(), salt, iterations, scratch, |dk| Cipher::ccm(dk, rng))
    }

    /// [`new`](Self::new) under the AES key wrap with padding, as `id-aes*-wrap-pad` (RFC
    /// 5649), which takes no IV and so no RNG. The plaintext must be of one octet or more.
    ///
    /// # Errors
    /// As [`new`](Self::new), less the RNG's.
    pub fn new_kwp(
        password: &Password,
        salt: &[u8],
        iterations: u32,
        scratch: &'s mut [u8],
    ) -> Result<Self, PKIXError> {
        Self::keyed(password.octets(), salt, iterations, scratch, Cipher::kwp)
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
        let scratch = crate::operator::mac::params_scratch(salt, scratch);
        Self::new(password, salt, iterations, rng, scratch)
    }

    /// [`new_ccm`](Self::new_ccm) with its parameters in a `Vec`, as
    /// [`new_vec_backed`](Self::new_vec_backed) has them.
    ///
    /// # Errors
    /// As [`new_ccm`](Self::new_ccm), less the scratch's.
    #[cfg(feature = "alloc")]
    pub fn new_ccm_vec_backed(
        password: &Password,
        salt: &[u8],
        iterations: u32,
        rng: &mut dyn RNG,
        scratch: &'s mut alloc::vec::Vec<u8>,
    ) -> Result<Self, PKIXError> {
        let scratch = crate::operator::mac::params_scratch(salt, scratch);
        Self::new_ccm(password, salt, iterations, rng, scratch)
    }

    /// [`new_kwp`](Self::new_kwp) with its parameters in a `Vec`, as
    /// [`new_vec_backed`](Self::new_vec_backed) has them.
    ///
    /// # Errors
    /// As [`new_kwp`](Self::new_kwp), less the scratch's.
    #[cfg(feature = "alloc")]
    pub fn new_kwp_vec_backed(
        password: &Password,
        salt: &[u8],
        iterations: u32,
        scratch: &'s mut alloc::vec::Vec<u8>,
    ) -> Result<Self, PKIXError> {
        let scratch = crate::operator::mac::params_scratch(salt, scratch);
        Self::new_kwp(password, salt, iterations, scratch)
    }

    /// [`new_ccm`](Self::new_ccm), or with `key_wrap` [`new_kwp`](Self::new_kwp), keyed from
    /// the octets a format makes of its password where those are not a [`Password`]'s. The
    /// derivation asks its rule for a password's length of `octets`: a format that adds to
    /// the password asks it of the password itself, before this.
    #[cfg(feature = "bcfks")]
    pub(crate) fn new_from_octets(
        octets: &dyn KeyMaterialTrait,
        salt: &[u8],
        iterations: u32,
        key_wrap: bool,
        rng: &mut dyn RNG,
        scratch: &'s mut [u8],
    ) -> Result<Self, PKIXError> {
        Self::keyed(octets, salt, iterations, scratch, |dk| {
            if key_wrap { Cipher::kwp(dk) } else { Cipher::ccm(dk, rng) }
        })
    }

    /// What [`PrivateKeyInfo::encrypt_out_len`](crate::pkcs::PrivateKeyInfo::encrypt_out_len)
    /// gives for a key whose encoding is `private_key_info_len` octets, under an encryptor
    /// [`new`](Self::new) makes with a salt of `salt`'s length and `iterations`: the
    /// length without the encryptor, for sizing a buffer before a key is derived.
    #[cfg(feature = "alloc")]
    pub(crate) fn private_key_encrypt_out_len(
        salt: &[u8],
        iterations: u32,
        private_key_info_len: usize,
    ) -> Result<usize, PKIXError> {
        // AES's block, and so the IV's length.
        const BLOCK_LEN: usize = 16;
        let with_header = |tag, constructed, content: usize| {
            header_len(tag, constructed, content).saturating_add(content)
        };
        // The identifier `keyed` writes, about an IV of zeros.
        let mut iv = [0u8; BLOCK_LEN + 2];
        let iv = encode_to_slice(&OctetString::new(&[0u8; BLOCK_LEN]), &mut iv)?;
        let scheme = AlgorithmIdentifier {
            algorithm: <AESAlgorithm<KEY_LEN> as AESKeyLen<KEY_LEN>>::CBC,
            parameters: Some(AlgorithmParameters::Unknown(Any::from_der(iv)?)),
        };
        let parameters = Self::parameters(salt, iterations, scheme);
        let algorithm = with_header(
            Tag::SEQUENCE,
            true,
            Encode::encoded_len(&ID_PBES2)?.saturating_add(Encode::encoded_len(&parameters)?),
        );
        // RFC 5652 Section 6.3's padding, as the encryptor's `encrypted_len` has it.
        let encrypted =
            (private_key_info_len / BLOCK_LEN).saturating_add(1).saturating_mul(BLOCK_LEN);
        let content = algorithm.saturating_add(with_header(Tag::OCTET_STRING, false, encrypted));
        Ok(with_header(Tag::SEQUENCE, true, content).saturating_add(private_key_info_len))
    }

    /// The parameters of PBES2 for a key of `KEY_LEN` octets from PBKDF2 under HMAC with
    /// `H`.
    fn parameters<'p>(
        salt: &'p [u8],
        iterations: u32,
        encryption_scheme: AlgorithmIdentifier<'p>,
    ) -> PBES2WithPBKDF2<'p> {
        PBES2WithPBKDF2 {
            key_derivation_func: PBKDF2AlgorithmIdentifier {
                algorithm: ID_PBKDF2,
                parameters: PBKDF2_params {
                    salt: PBKDF2Salt::Specified(OctetString::new(salt)),
                    iteration_count: iterations,
                    key_length: Some(KEY_LEN as u32),
                    prf: Some(hmac_identifier(H::HMAC_ID)),
                },
            },
            encryption_scheme,
        }
    }

    /// An encryptor keyed from `octets`, a password as PBKDF2 takes it.
    fn keyed(
        octets: &dyn KeyMaterialTrait,
        salt: &[u8],
        iterations: u32,
        scratch: &'s mut [u8],
        cipher: impl FnOnce(&KeyMaterial<MAX_MAC_LEN>) -> Result<Cipher<KEY_LEN>, PKIXError>,
    ) -> Result<Self, PKIXError> {
        let count = creation_iterations(iterations)?;
        let cipher = cipher(&pbkdf2_key_from_octets::<H>(octets, salt, count, KEY_LEN)?)?;
        let mut scheme = [0u8; CCM_PARAMS_LEN];
        let parameters = Self::parameters(salt, iterations, cipher.identifier(&mut scheme)?);
        let algorithm = identifier_in(ID_PBES2, &parameters, scratch)?;
        Ok(PBES2Encryptor { algorithm, cipher, _hash: PhantomData })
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

/// A [`PasswordEncryptor`] for PBES2 with scrypt as its key derivation function (RFC 7914
/// Section 7): the cipher is AES with a `KEY_LEN`-octet key, in the mode of the
/// constructor, as [`PBES2Encryptor`] has them.
pub struct PBES2ScryptEncryptor<'s, const KEY_LEN: usize> {
    algorithm: AlgorithmIdentifier<'s>,
    cipher: Cipher<KEY_LEN>,
}

impl<'s, const KEY_LEN: usize> PBES2ScryptEncryptor<'s, KEY_LEN>
where
    AESAlgorithm<KEY_LEN>: AESKeyLen<KEY_LEN>,
{
    /// An encryptor in CBC, keyed from `password` with `salt` by scrypt under `params`, in
    /// the working memory `work`, which is wiped; its IV is from `rng`. `work` must be
    /// [`ScryptParams::work_len`] long, and `scratch` as [`PBES2Encryptor::new`] has it.
    ///
    /// # Errors
    /// [`PKIXError::InvalidForCreation`] for parameters a reader counts as less work than
    /// [`MIN_ITERATIONS`] iterations ([`PBES2Decryptor`] has the measure) or with `r` above
    /// [`MAX_SCRYPT_BLOCK_SIZE`],
    /// [`PKIXError::KDF`] if `work` is too short or the derivation refuses,
    /// [`PKIXError::Cipher`] if `rng` fails, and [`PKIXError::ASN1`] if `scratch` is too
    /// small.
    pub fn new(
        password: &Password,
        salt: &[u8],
        params: ScryptParams,
        work: &mut [u8],
        rng: &mut dyn RNG,
        scratch: &'s mut [u8],
    ) -> Result<Self, PKIXError> {
        let dk = scrypt_creation_key(password.octets(), salt, params, Some(work), KEY_LEN)?;
        Self::keyed(Cipher::cbc(&dk, rng)?, salt, params, scratch)
    }

    /// [`new`](Self::new) in CCM, as [`PBES2Encryptor::new_ccm`] has it.
    ///
    /// # Errors
    /// As [`new`](Self::new).
    pub fn new_ccm(
        password: &Password,
        salt: &[u8],
        params: ScryptParams,
        work: &mut [u8],
        rng: &mut dyn RNG,
        scratch: &'s mut [u8],
    ) -> Result<Self, PKIXError> {
        let dk = scrypt_creation_key(password.octets(), salt, params, Some(work), KEY_LEN)?;
        Self::keyed(Cipher::ccm(&dk, rng)?, salt, params, scratch)
    }

    /// [`new`](Self::new) under the AES key wrap with padding, as
    /// [`PBES2Encryptor::new_kwp`] has it.
    ///
    /// # Errors
    /// As [`new`](Self::new), less the RNG's.
    pub fn new_kwp(
        password: &Password,
        salt: &[u8],
        params: ScryptParams,
        work: &mut [u8],
        scratch: &'s mut [u8],
    ) -> Result<Self, PKIXError> {
        let dk = scrypt_creation_key(password.octets(), salt, params, Some(work), KEY_LEN)?;
        Self::keyed(Cipher::kwp(&dk)?, salt, params, scratch)
    }

    /// [`new`](Self::new) with its working memory allocated for the call and its parameters
    /// in a `Vec` that is lengthened to what they need: an empty one will do. What it held
    /// is overwritten.
    ///
    /// # Errors
    /// As [`new`](Self::new), less the scratch's and the working memory's length, and
    /// [`PKIXError::KDF`] if the working memory cannot be allocated.
    #[cfg(feature = "alloc")]
    pub fn new_vec_backed(
        password: &Password,
        salt: &[u8],
        params: ScryptParams,
        rng: &mut dyn RNG,
        scratch: &'s mut alloc::vec::Vec<u8>,
    ) -> Result<Self, PKIXError> {
        let dk = scrypt_creation_key(password.octets(), salt, params, None, KEY_LEN)?;
        let scratch = crate::operator::mac::params_scratch(salt, scratch);
        Self::keyed(Cipher::cbc(&dk, rng)?, salt, params, scratch)
    }

    /// [`new_ccm`](Self::new_ccm) with its working memory allocated and its parameters in
    /// a `Vec`, as [`new_vec_backed`](Self::new_vec_backed) has them.
    ///
    /// # Errors
    /// As [`new_vec_backed`](Self::new_vec_backed).
    #[cfg(feature = "alloc")]
    pub fn new_ccm_vec_backed(
        password: &Password,
        salt: &[u8],
        params: ScryptParams,
        rng: &mut dyn RNG,
        scratch: &'s mut alloc::vec::Vec<u8>,
    ) -> Result<Self, PKIXError> {
        let dk = scrypt_creation_key(password.octets(), salt, params, None, KEY_LEN)?;
        let scratch = crate::operator::mac::params_scratch(salt, scratch);
        Self::keyed(Cipher::ccm(&dk, rng)?, salt, params, scratch)
    }

    /// [`new_kwp`](Self::new_kwp) with its working memory allocated and its parameters in
    /// a `Vec`, as [`new_vec_backed`](Self::new_vec_backed) has them.
    ///
    /// # Errors
    /// As [`new_vec_backed`](Self::new_vec_backed), less the RNG's.
    #[cfg(feature = "alloc")]
    pub fn new_kwp_vec_backed(
        password: &Password,
        salt: &[u8],
        params: ScryptParams,
        scratch: &'s mut alloc::vec::Vec<u8>,
    ) -> Result<Self, PKIXError> {
        let dk = scrypt_creation_key(password.octets(), salt, params, None, KEY_LEN)?;
        let scratch = crate::operator::mac::params_scratch(salt, scratch);
        Self::keyed(Cipher::kwp(&dk)?, salt, params, scratch)
    }

    /// [`new_ccm`](Self::new_ccm), or with `key_wrap` [`new_kwp`](Self::new_kwp), keyed from
    /// the octets a format makes of its password, as [`PBES2Encryptor::new_from_octets`] is;
    /// with no `work`, scrypt's working memory is allocated, and without the `alloc` feature
    /// refused.
    #[cfg(feature = "bcfks")]
    pub(crate) fn new_from_octets(
        octets: &dyn KeyMaterialTrait,
        salt: &[u8],
        params: ScryptParams,
        work: Option<&mut [u8]>,
        key_wrap: bool,
        rng: &mut dyn RNG,
        scratch: &'s mut [u8],
    ) -> Result<Self, PKIXError> {
        let dk = scrypt_creation_key(octets, salt, params, work, KEY_LEN)?;
        let cipher = if key_wrap { Cipher::kwp(&dk)? } else { Cipher::ccm(&dk, rng)? };
        Self::keyed(cipher, salt, params, scratch)
    }

    fn keyed(
        cipher: Cipher<KEY_LEN>,
        salt: &[u8],
        params: ScryptParams,
        scratch: &'s mut [u8],
    ) -> Result<Self, PKIXError> {
        let mut scheme = [0u8; CCM_PARAMS_LEN];
        let parameters = PBES2WithScrypt {
            key_derivation_func: ScryptAlgorithmIdentifier {
                algorithm: ID_SCRYPT,
                parameters: scrypt_params {
                    salt: OctetString::new(salt),
                    cost_parameter: 1u64 << params.log2_n(),
                    block_size: params.r(),
                    parallelization_parameter: params.p(),
                    key_length: Some(KEY_LEN as u32),
                },
            },
            encryption_scheme: cipher.identifier(&mut scheme)?,
        };
        let algorithm = identifier_in(ID_PBES2, &parameters, scratch)?;
        Ok(PBES2ScryptEncryptor { algorithm, cipher })
    }
}

impl<'s, const KEY_LEN: usize> PasswordEncryptor<'s> for PBES2ScryptEncryptor<'s, KEY_LEN>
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

/// The key of `len` octets an encryptor is made with under scrypt from `octets`, a password as
/// scrypt takes it, in `work`, or in memory allocated for the call where there is none.
pub(crate) fn scrypt_creation_key(
    octets: &dyn KeyMaterialTrait,
    salt: &[u8],
    params: ScryptParams,
    work: Option<&mut [u8]>,
    len: usize,
) -> Result<KeyMaterial<MAX_MAC_LEN>, PKIXError> {
    if scrypt_work(u32::from(params.log2_n()), params.r(), params.p()) < u64::from(MIN_ITERATIONS) {
        return Err(PKIXError::InvalidForCreation("scrypt at less work than MIN_ITERATIONS"));
    }
    if params.r() > MAX_SCRYPT_BLOCK_SIZE {
        return Err(PKIXError::InvalidForCreation("scrypt at r above MAX_SCRYPT_BLOCK_SIZE"));
    }
    let mut dk = KeyMaterial::<MAX_MAC_LEN>::new();
    // The parameters are the caller's own, and so is the memory they ask for.
    let scrypt = Scrypt::new(params).with_max_work_len(params.work_len());
    match work {
        Some(work) => scrypt.derive_key_with_memory_out(octets, salt, len, work, &mut dk)?,
        #[cfg(feature = "alloc")]
        None => scrypt.derive_key_out(octets, salt, len, &mut dk)?,
        #[cfg(not(feature = "alloc"))]
        None => return Err(PKIXError::NotAcceptedByPolicy),
    };
    Ok(dk)
}

/// The memory a [`PBES2Decryptor`] gives scrypt's `N` blocks at most, and its `p` blocks,
/// unless told otherwise: 1 GiB, the limit of bc-java's BCFKS key store, which bounds them
/// so. At the default iteration limit the work stops a message under 256 MiB first.
pub const DEFAULT_SCRYPT_MEMORY_LIMIT: usize = 1 << 30;

/// The largest scrypt block size `r` that is read or written, which is bc-java's limit. The
/// usual value is 8.
pub const MAX_SCRYPT_BLOCK_SIZE: u32 = 1024;

/// What a reader counts scrypt under `N = 2^log2_n`, `r` and `p` as, in iterations of
/// PBKDF2: `(N / 2 + 5) * r * p`, within about a third of the time measured against PBKDF2
/// under HMAC with SHA-256. The 5 is its two PBKDF2 steps over `128 * r * p` octets
/// (RFC 7914 Section 6, steps 1 and 3), and `N / 2` scryptROMix's `2 * N` calls of
/// scryptBlockMix (Section 5).
pub(crate) fn scrypt_work(log2_n: u32, r: u32, p: u32) -> u64 {
    let work = 1u128
        .checked_shl(log2_n)
        .and_then(|n| (n / 2 + 5).checked_mul(u128::from(r) * u128::from(p)))
        .unwrap_or(u128::MAX);
    u64::try_from(work).unwrap_or(u64::MAX)
}

/// The key derivation a PBES2 structure names, with what it costs.
struct KeyDerivation<'a> {
    salt: &'a [u8],
    function: Function,
    /// `keyLength`, which either function may leave out.
    key_length: Option<u32>,
    /// The time it takes, in iterations of PBKDF2.
    work: u64,
}

/// The pseudorandom function of a PBKDF2 that is read: HMAC over a [`MACHash`], or over SHA-1,
/// which is never written.
#[derive(Clone, Copy)]
enum Prf {
    SHA1,
    Named(NamedHash),
}

impl Prf {
    /// Reads `prf`, which is HMAC with SHA-1 when absent: "prf AlgorithmIdentifier
    /// {{PBKDF2-PRFs}} DEFAULT algid-hmacWithSHA1" (RFC 8018 Appendix A.2).
    fn read(prf: Option<&AlgorithmIdentifier<'_>>) -> Result<Self, PKIXError> {
        match prf {
            None => Ok(Prf::SHA1),
            Some(prf) if prf.algorithm == ID_HMAC_WITH_SHA1 => match prf.parameters {
                None | Some(AlgorithmParameters::Null(_)) => Ok(Prf::SHA1),
                _ => Err(PKIXError::AlgorithmMismatch),
            },
            Some(prf) => Ok(Prf::Named(NamedHash::hmac(prf)?)),
        }
    }

    /// PBKDF2's `len` octets from a password's octets.
    fn derive(
        self,
        octets: &dyn KeyMaterialTrait,
        salt: &[u8],
        iterations: NonZeroU32,
        len: usize,
    ) -> Result<KeyMaterial<MAX_MAC_LEN>, PKIXError> {
        match self {
            Prf::SHA1 => pbkdf2_key_allow_weak::<SHA1>(octets, salt, iterations, len),
            Prf::Named(hash) => hash.pbkdf2_key_allow_weak(octets, salt, iterations, len),
        }
    }
}

enum Function {
    PBKDF2 {
        prf: Prf,
        iterations: u32,
    },
    /// `N = 2^log2_n`, `r` and `p`, with the working memory they need.
    Scrypt {
        log2_n: u32,
        r: u32,
        p: u32,
        work_len: u128,
    },
}

impl<'a> KeyDerivation<'a> {
    /// Reads `keyDerivationFunc`: nothing is derived. With `p_as_r`, scrypt's block size is
    /// taken for its parallelization parameter as well.
    fn read(kdf: &AlgorithmIdentifier<'a>, p_as_r: bool) -> Result<Self, PKIXError> {
        let Some(AlgorithmParameters::Unknown(parameters)) = &kdf.parameters else {
            return Err(PKIXError::AlgorithmMismatch);
        };
        // Under BER, as the MAC verifiers read theirs: a file that is BER has them so.
        if kdf.algorithm == ID_PBKDF2 {
            let parameters = parameters.decode_as::<PBKDF2_params<'a>>(&Config::BER)?;
            let PBKDF2Salt::Specified(salt) = &parameters.salt else {
                return Err(PKIXError::AlgorithmMismatch);
            };
            let prf = Prf::read(parameters.prf.as_ref())?;
            let iterations = parameters.iteration_count;
            Ok(KeyDerivation {
                salt: salt.as_bytes(),
                function: Function::PBKDF2 { prf, iterations },
                key_length: parameters.key_length,
                work: u64::from(iterations),
            })
        } else if kdf.algorithm == ID_SCRYPT {
            let parameters = parameters.decode_as::<scrypt_params<'a>>(&Config::BER)?;
            // RFC 7914 Section 2: N "must be larger than 1, a power of 2".
            let n = parameters.cost_parameter;
            if n < 2 || !n.is_power_of_two() {
                return Err(PKIXError::AlgorithmMismatch);
            }
            let (log2_n, r) = (n.trailing_zeros(), parameters.block_size);
            let p = if p_as_r { r } else { parameters.parallelization_parameter };
            // V is N blocks of 128 * r octets, B is p of them, and ROMix needs one more.
            let work_len = (u128::from(n) + u128::from(p) + 1) * 128 * u128::from(r);
            Ok(KeyDerivation {
                salt: parameters.salt.as_bytes(),
                function: Function::Scrypt { log2_n, r, p, work_len },
                key_length: parameters.key_length,
                work: scrypt_work(log2_n, r, p),
            })
        } else {
            Err(PKIXError::AlgorithmMismatch)
        }
    }
}

/// A [`PasswordDecryptor`] for PBES2 with the parameters the structure names: PBKDF2 under
/// HMAC over a [`MACHash`], or over SHA-1, with a specified salt, or scrypt (RFC 7914), and
/// AES at any of its key lengths in CBC, in CCM with a nonce of 12 octets and a tag of 8, 12 or
/// 16, or as the key wrap with padding. The parameters of PBES2, of its key derivation and of CCM are
/// read as BER, though with no string in segments, and CCM's tag length of 12 as its default,
/// absent, or written out. A `keyLength` that is not the cipher's is refused. Under CCM and the
/// key wrap a ciphertext that does not open, for a wrong password or for damage, is
/// [`SymmetricCipherError::DecryptionFailed`].
///
/// HMAC with SHA-1 is what an absent `prf` means (RFC 8018 Appendix A.2), and OpenSSL 1.0.2
/// and bc-java before 1.88 write that by default. It is read and never written. Such a file may
/// not take its password as UTF-8: bc-java's `JceOpenSSLPKCS8EncryptorBuilder` then takes the
/// low 8 bits of each character, so a password that is not ASCII is given as those octets, to
/// [`Password::from_bytes`].
///
/// The work a message may ask for is bounded before anything is derived. An iteration
/// count above the decryptor's maximum is refused, and scrypt counts toward the same
/// maximum as `(N / 2 + 5) * r * p` iterations, which is about the time it takes; scrypt is
/// also refused where its `N` blocks of `128 * r` octets, or its `p` blocks, are more than
/// [`with_scrypt_memory_limit`](Self::with_scrypt_memory_limit) allows, and where `r` is
/// above [`MAX_SCRYPT_BLOCK_SIZE`]: bc-java's two bounds. Its working memory is
/// `128 * r * (N + p + 1)` octets, so up to twice that limit and a block. A count as low as
/// one is read, since what was encrypted so can be opened no other way:
/// [`MIN_ITERATIONS`] is the least that is written, and the least a MAC is verified with.
///
/// scrypt's working memory is allocated for each decryption, or is what
/// [`with_scrypt_memory`](Self::with_scrypt_memory) lent; without the `alloc` feature and
/// with none lent, scrypt is refused.
pub struct PBES2Decryptor<'k> {
    password: &'k (dyn KeyMaterialTrait + Sync),
    max_iterations: u32,
    scrypt_memory_limit: usize,
    scrypt_memory: Cell<Option<&'k mut [u8]>>,
    scrypt_p_as_r: bool,
}

// It is `Send`, the memory it was lent with it; the `Cell` keeps it from being `Sync`.
const _: fn() = || {
    fn is_send<T: Send>() {}
    is_send::<PBES2Decryptor<'static>>();
};

impl<'k> PBES2Decryptor<'k> {
    /// A decryptor over `password`, accepting up to [`DEFAULT_MAX_ITERATIONS`] and giving
    /// scrypt up to [`DEFAULT_SCRYPT_MEMORY_LIMIT`].
    pub const fn new(password: &'k Password) -> Self {
        Self::new_from_octets(password.octets())
    }

    /// [`new`](Self::new) over the octets a format makes of its password where those are
    /// not a [`Password`]'s: `octets` is the key of the PRF, at no strength.
    pub(crate) const fn new_from_octets(octets: &'k (dyn KeyMaterialTrait + Sync)) -> Self {
        PBES2Decryptor {
            password: octets,
            max_iterations: DEFAULT_MAX_ITERATIONS,
            scrypt_memory_limit: DEFAULT_SCRYPT_MEMORY_LIMIT,
            scrypt_memory: Cell::new(None),
            scrypt_p_as_r: false,
        }
    }

    /// Runs scrypt with its block size `r` in place of the parallelization parameter the
    /// structure names, in the derivation and in what is counted of it: what Bouncy Castle
    /// Java's BCFKS key store derived with up to release 1.86.
    #[cfg(feature = "bcfks")]
    pub(crate) const fn with_scrypt_block_size_as_parallelization(mut self) -> Self {
        self.scrypt_p_as_r = true;
        self
    }

    /// Accepts up to `max_iterations`: the work a message may ask of this decryptor.
    pub const fn with_max_iterations(mut self, max_iterations: u32) -> Self {
        self.max_iterations = max_iterations;
        self
    }

    /// Gives scrypt's `N` blocks up to `limit` octets, and its `p` blocks: the memory
    /// a message may ask of this decryptor, which is at most both and a block more.
    pub const fn with_scrypt_memory_limit(mut self, limit: usize) -> Self {
        self.scrypt_memory_limit = limit;
        self
    }

    /// Runs scrypt in `memory` and allocates none: parameters that need more than it holds
    /// are refused, as those above the limit are. What scrypt used of it is wiped after
    /// each decryption.
    pub fn with_scrypt_memory(self, memory: &'k mut [u8]) -> Self {
        self.scrypt_memory.set(Some(memory));
        self
    }

    /// The work `algorithm` asks of [`decrypt_out`](Self::decrypt_out), in iterations of
    /// PBKDF2, for a caller that bounds the work of several.
    ///
    /// # Errors
    /// [`PKIXError::AlgorithmMismatch`] and [`PKIXError::ASN1`], as decryption reports them.
    pub(crate) fn work(algorithm: &AlgorithmIdentifier<'_>) -> Result<u64, PKIXError> {
        Ok(KeyDerivation::read(&Self::parameters(algorithm)?.key_derivation_func, false)?.work)
    }

    /// The work the key derivation `kdf`, a `keyDerivationFunc`, asks of this decryptor, in
    /// iterations of PBKDF2.
    ///
    /// # Errors
    /// [`PKIXError::AlgorithmMismatch`] and [`PKIXError::ASN1`], as decryption reports them.
    #[cfg(feature = "bcfks")]
    pub(crate) fn key_derivation_work(
        &self,
        kdf: &AlgorithmIdentifier<'_>,
    ) -> Result<u64, PKIXError> {
        Ok(KeyDerivation::read(kdf, self.scrypt_p_as_r)?.work)
    }

    /// The key `kdf`, a `keyDerivationFunc`, derives at the `keyLength` it names, within
    /// this decryptor's limits: for a format that keys something other than PBES2's cipher
    /// the same way.
    ///
    /// # Errors
    /// Those of the derivation in [`decrypt_out`](Self::decrypt_out), and
    /// [`PKIXError::AlgorithmMismatch`] for a `keyLength` that is absent or above
    /// [`MAX_MAC_LEN`].
    #[cfg(feature = "bcfks")]
    pub(crate) fn derive_key(
        &self,
        kdf: &AlgorithmIdentifier<'_>,
    ) -> Result<KeyMaterial<MAX_MAC_LEN>, PKIXError> {
        let kdf = KeyDerivation::read(kdf, self.scrypt_p_as_r)?;
        let len = kdf.key_length.map_or(0, |len| len as usize);
        if len == 0 || len > MAX_MAC_LEN {
            return Err(PKIXError::AlgorithmMismatch);
        }
        self.derive(&kdf, len)
    }

    fn parameters<'a>(algorithm: &AlgorithmIdentifier<'a>) -> Result<PBES2_params<'a>, PKIXError> {
        if algorithm.algorithm != ID_PBES2 {
            return Err(PKIXError::AlgorithmMismatch);
        }
        let Some(AlgorithmParameters::Unknown(parameters)) = &algorithm.parameters else {
            return Err(PKIXError::AlgorithmMismatch);
        };
        // Under BER, as the MAC verifiers read theirs: a file that is BER has them so.
        Ok(parameters.decode_as::<PBES2_params<'_>>(&Config::BER)?)
    }

    /// Whether scrypt may have `work_len` octets of working memory: what was lent holds
    /// them, or none was lent and they can be allocated.
    fn has_scrypt_memory(&self, work_len: usize) -> bool {
        let lent = self.scrypt_memory.take();
        let has = match &lent {
            Some(memory) => memory.len() >= work_len,
            None => cfg!(feature = "alloc"),
        };
        self.scrypt_memory.set(lent);
        has
    }

    /// The key of `len` octets, once the work is within the decryptor's limits.
    fn derive(
        &self,
        kdf: &KeyDerivation<'_>,
        len: usize,
    ) -> Result<KeyMaterial<MAX_MAC_LEN>, PKIXError> {
        if kdf.work > u64::from(self.max_iterations) {
            return Err(PKIXError::NotAcceptedByPolicy);
        }
        match kdf.function {
            Function::PBKDF2 { prf, iterations } => {
                let iterations = NonZeroU32::new(iterations).ok_or(PKIXError::AlgorithmMismatch)?;
                prf.derive(self.password, kdf.salt, iterations, len)
            }
            Function::Scrypt { log2_n, r, p, work_len } => {
                if r > MAX_SCRYPT_BLOCK_SIZE {
                    return Err(PKIXError::NotAcceptedByPolicy);
                }
                // V, of N blocks of 128 * r octets, and B, of p, are each within the limit.
                let (block, limit) = (128 * u128::from(r), self.scrypt_memory_limit as u128);
                if block << log2_n > limit || block * u128::from(p) > limit {
                    return Err(PKIXError::NotAcceptedByPolicy);
                }
                let work_len =
                    usize::try_from(work_len).map_err(|_| PKIXError::NotAcceptedByPolicy)?;
                if !self.has_scrypt_memory(work_len) {
                    return Err(PKIXError::NotAcceptedByPolicy);
                }
                let params = ScryptParams::new(log2_n as u8, r, p)?;
                let scrypt = Scrypt::new(params).with_max_work_len(work_len);
                let mut dk = KeyMaterial::<MAX_MAC_LEN>::new();
                let password = self.password;
                if let Some(memory) = self.scrypt_memory.take() {
                    let derived = derive_key_allow_weak_with_memory_out(
                        &scrypt, password, kdf.salt, len, memory, &mut dk,
                    );
                    self.scrypt_memory.set(Some(memory));
                    derived?;
                    return Ok(dk);
                }
                #[cfg(feature = "alloc")]
                {
                    bouncycastle_digest::scrypt::hazmat::derive_key_allow_weak_out(
                        &scrypt, password, kdf.salt, len, &mut dk,
                    )?;
                    Ok(dk)
                }
                #[cfg(not(feature = "alloc"))]
                Err(PKIXError::NotAcceptedByPolicy)
            }
        }
    }

    fn decrypt(
        &self,
        algorithm: &AlgorithmIdentifier<'_>,
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, PKIXError> {
        let parameters = Self::parameters(algorithm)?;
        let kdf = KeyDerivation::read(&parameters.key_derivation_func, self.scrypt_p_as_r)?;
        let scheme = &parameters.encryption_scheme;
        let (key_len, mode) = Mode::read(scheme)?;
        const { assert!(MAX_MAC_LEN >= 32) };
        if kdf.key_length.is_some_and(|len| len as usize != key_len) {
            return Err(PKIXError::AlgorithmMismatch);
        }
        let dk = self.derive(&kdf, key_len)?;
        match (mode, key_len) {
            (Mode::Cbc, _) => decryptor(&AESInputDecryptorProvider::new(), scheme, &dk)?
                .decrypt_out(ciphertext, out),
            (Mode::Ccm { nonce, tag_len }, 16) => {
                ccm_decrypt::<16>(&dk, &nonce, tag_len, ciphertext, out)
            }
            (Mode::Ccm { nonce, tag_len }, 24) => {
                ccm_decrypt::<24>(&dk, &nonce, tag_len, ciphertext, out)
            }
            (Mode::Ccm { nonce, tag_len }, _) => {
                ccm_decrypt::<32>(&dk, &nonce, tag_len, ciphertext, out)
            }
            (Mode::Kwp, 16) => kwp_unwrap::<16>(&dk, ciphertext, out),
            (Mode::Kwp, 24) => kwp_unwrap::<24>(&dk, ciphertext, out),
            (Mode::Kwp, _) => kwp_unwrap::<32>(&dk, ciphertext, out),
        }
    }
}

/// The mode an `encryptionScheme` names, with what its parameters hold beyond CBC's.
enum Mode {
    Cbc,
    Ccm { nonce: [u8; CCM_NONCE_LEN], tag_len: CCMTagLen },
    Kwp,
}

/// The CCM tag lengths that are read: what is written, RFC 5084's default and the whole
/// tag.
#[derive(Clone, Copy)]
enum CCMTagLen {
    Eight,
    Twelve,
    Sixteen,
}

impl Mode {
    /// The key length and mode `scheme` names; CBC's IV is left to its decryptor.
    fn read(scheme: &AlgorithmIdentifier<'_>) -> Result<(usize, Self), PKIXError> {
        let id = &scheme.algorithm;
        let is = |ids: [&OID<'static>; 3]| {
            ids.iter().zip([16usize, 24, 32]).find_map(|(of, len)| (*of == id).then_some(len))
        };
        if let Some(key_len) = is([&ID_AES128_CBC, &ID_AES192_CBC, &ID_AES256_CBC]) {
            Ok((key_len, Mode::Cbc))
        } else if let Some(key_len) = is([&ID_AES128_CCM, &ID_AES192_CCM, &ID_AES256_CCM]) {
            // RFC 5084 Section 3.1: "the AlgorithmIdentifier parameters field MUST be
            // present, and the parameters field must contain a CCMParameter". Read as the
            // key derivation's parameters are, so that an encoded default ICV length is 12.
            let Some(AlgorithmParameters::Unknown(parameters)) = &scheme.parameters else {
                return Err(PKIXError::AlgorithmMismatch);
            };
            let parameters: CCMParameters<'_> =
                parameters.decode_as(&Config::BER).map_err(|_| PKIXError::AlgorithmMismatch)?;
            let nonce = parameters.aes_nonce.as_bytes();
            let nonce = nonce.try_into().map_err(|_| PKIXError::AlgorithmMismatch)?;
            let tag_len = match parameters.aes_icv_len {
                8 => CCMTagLen::Eight,
                12 => CCMTagLen::Twelve,
                16 => CCMTagLen::Sixteen,
                _ => return Err(PKIXError::AlgorithmMismatch),
            };
            Ok((key_len, Mode::Ccm { nonce, tag_len }))
        } else if let Some(key_len) =
            is([&ID_AES128_WRAP_PAD, &ID_AES192_WRAP_PAD, &ID_AES256_WRAP_PAD])
        {
            // RFC 5649 Section 5: "the AlgorithmIdentifier parameter field MUST be absent".
            if scheme.parameters.is_some() {
                return Err(PKIXError::AlgorithmMismatch);
            }
            Ok((key_len, Mode::Kwp))
        } else {
            Err(PKIXError::AlgorithmMismatch)
        }
    }
}

/// What a ciphertext that does not open under the key is reported as, whichever of CCM and
/// the key wrap refused it and for whatever reason: a wrong password and a damaged
/// ciphertext are not told apart.
fn not_opened(e: SymmetricCipherError) -> PKIXError {
    PKIXError::Cipher(match e {
        SymmetricCipherError::AEADTagCheckFailed => SymmetricCipherError::DecryptionFailed,
        other => other,
    })
}

/// `ciphertext`, CCM's with its tag after it, under `dk` and no associated data.
fn ccm_decrypt<const N: usize>(
    dk: &KeyMaterial<MAX_MAC_LEN>,
    nonce: &[u8; CCM_NONCE_LEN],
    tag_len: CCMTagLen,
    ciphertext: &[u8],
    out: &mut [u8],
) -> Result<usize, PKIXError>
where
    AESAlgorithm<N>: AESKeyLen<N>,
{
    fn run<K, const N: usize, const TAG_LEN: usize>(
        key: &KeyMaterial<N>,
        nonce: &[u8; CCM_NONCE_LEN],
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, PKIXError>
    where
        K: FromKeyMaterial<N> + AEADDeclaredDecryptionKey<N, CCM_NONCE_LEN, TAG_LEN, TAG_LEN>,
    {
        // The key is taken at the strength it has: one derived from a password has none.
        let key = K::from_key_material_allow_weak(key)?;
        key.decrypt_out(nonce, &[], ciphertext, out).map_err(not_opened)
    }
    let key = typed::<N>(dk)?;
    match tag_len {
        CCMTagLen::Eight => run::<CCMKey<N, 8>, N, 8>(&key, nonce, ciphertext, out),
        CCMTagLen::Twelve => run::<CCMKey<N, 12>, N, 12>(&key, nonce, ciphertext, out),
        CCMTagLen::Sixteen => run::<CCMKey<N, 16>, N, 16>(&key, nonce, ciphertext, out),
    }
}

/// `ciphertext`, the key wrap with padding's, under `dk`.
fn kwp_unwrap<const N: usize>(
    dk: &KeyMaterial<MAX_MAC_LEN>,
    ciphertext: &[u8],
    out: &mut [u8],
) -> Result<usize, PKIXError>
where
    AESAlgorithm<N>: AESKeyLen<N>,
{
    let key = KWPKey::<N>::from_key_material_allow_weak(&typed::<N>(dk)?)?;
    key.unwrap_out(ciphertext, out).map_err(not_opened)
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
        prf: Some(hmac_identifier(H::HMAC_ID)),
    };
    identifier_in(ID_PBKDF2, &parameters, scratch)
}

/// Writes a CMS password recipient's key under the AES key wrap (RFC 3565 Section 2.5),
/// its `KEK_LEN`-octet key-encryption key PBKDF2's under HMAC over `H`; the key wrapped,
/// an AES content-encryption key or an authenticated-data's MAC key, is of 16 octets or
/// more in whole 64-bit blocks, which is what the key wrap takes (RFC 3394 Section 2). The
/// key wrap is the library's own, called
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
    /// [`MIN_ITERATIONS`], zero included,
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
            // wrap algorithm applied to the AES CEK value." The key of an authenticated-data
            // is a MAC key, so what is asked is what the algorithm takes (RFC 3394 Section
            // 2.2.1: "The plaintext consists of n 64-bit blocks", and Section 2: "The only
            // restriction the key wrap algorithm places on n is that n be at least two").
            if key.len() < 16 || !key.len().is_multiple_of(8) {
                return Err(PKIXError::Cipher(SymmetricCipherError::InvalidInputLength(
                    "the AES key wrap of a password recipient is of two or more whole 64-bit blocks",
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
    /// [`MIN_ITERATIONS`], zero included,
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
/// an absent `prf` means (`DEFAULT algid-hmacWithSHA1`, RFC 8018 Appendix A.2) and OpenSSL
/// 3.0 and bc-java before 1.88 write for a password recipient, or over a [`MACHash`], over a
/// specified salt. The content-encryption key is under it in one of two forms: the AES key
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

    /// Whether `kdf` is refused for its iterations alone.
    pub(crate) fn exceeds_max_iterations(&self, kdf: &AlgorithmIdentifier<'_>) -> bool {
        matches!(self.derivation(kdf), Err(PKIXError::NotAcceptedByPolicy))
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
        let prf = Prf::read(parameters.prf.as_ref())?;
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
        self.prf.derive(password.octets(), self.salt, self.iterations, len)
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
        let Cipher::Cbc(cipher) = &encryptor.cipher else { panic!() };
        assert_eq!(cipher.key_strength(), SecurityStrength::None);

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
        let scheme = cipher.algorithm_identifier();
        let decryptor = decryptor(&provider, &scheme, &dk).unwrap();
        assert_eq!(decryptor.key_strength(), SecurityStrength::None);
    }

    /// The key an encryptor holds for CCM or the key wrap with padding claims no strength,
    /// from PBKDF2 and from scrypt, and neither does the cipher's key made from it, which
    /// only the route for a weak key makes.
    #[test]
    fn a_password_derived_key_claims_no_strength_in_ccm_or_the_key_wrap() {
        use bouncycastle_core::symmetric_key::KeyStrength;
        use bouncycastle_symmetric::modes::{CCM, KWP};

        fn check(cipher: &Cipher<32>, ccm: bool) {
            let key = match cipher {
                Cipher::Ccm { key, .. } if ccm => key,
                Cipher::Kwp(key) if !ccm => key,
                _ => panic!(),
            };
            assert_eq!(key.security_strength(), SecurityStrength::None);
            assert_eq!(key.key_type(), KeyType::SymmetricCipherKey);
            assert!(AES256Key::<CCM<12, 8>>::from_key_material(key).is_err());
            assert!(AES256Key::<KWP>::from_key_material(key).is_err());
            let ccm = AES256Key::<CCM<12, 8>>::from_key_material_allow_weak(key).unwrap();
            assert_eq!(ccm.security_strength(), SecurityStrength::None);
            let kwp = AES256Key::<KWP>::from_key_material_allow_weak(key).unwrap();
            assert_eq!(kwp.security_strength(), SecurityStrength::None);
        }

        let password = Password::from_bytes(&[0x70; 32]).unwrap();
        let mut rng = DefaultRNG::default();
        let mut scratch = [0u8; 256];
        let (salt, n) = ([7u8; 16], MIN_ITERATIONS);
        let ccm =
            PBES2Encryptor::<SHA256, 32>::new_ccm(&password, &salt, n, &mut rng, &mut scratch);
        check(&ccm.unwrap().cipher, true);
        let kwp = PBES2Encryptor::<SHA256, 32>::new_kwp(&password, &salt, n, &mut scratch);
        check(&kwp.unwrap().cipher, false);

        let params = ScryptParams::new(6, 4, 1).unwrap();
        let mut work = [0u8; 128 * 4 * (64 + 1 + 1)];
        let ccm = PBES2ScryptEncryptor::<32>::new_ccm(
            &password, &salt, params, &mut work, &mut rng, &mut scratch,
        );
        check(&ccm.unwrap().cipher, true);
        let cbc = PBES2ScryptEncryptor::<32>::new(
            &password, &salt, params, &mut work, &mut rng, &mut scratch,
        );
        let Cipher::Cbc(cipher) = &cbc.unwrap().cipher else { panic!() };
        assert_eq!(cipher.key_strength(), SecurityStrength::None);
        let kwp =
            PBES2ScryptEncryptor::<32>::new_kwp(&password, &salt, params, &mut work, &mut scratch);
        check(&kwp.unwrap().cipher, false);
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

        let password = Password::from_bytes(b"a longer secret").unwrap();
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

    /// The length `private_key_encrypt_out_len` gives without an encryptor is the one
    /// `PrivateKeyInfo::encrypt_out_len` gives with it and the one a key is encrypted in,
    /// for every hash and key length, at key lengths on each side of a block, at salts of
    /// two lengths and at counts whose INTEGERs are of two.
    #[cfg(feature = "alloc")]
    #[test]
    fn the_length_without_an_encryptor_is_the_encryptors() {
        use crate::pkcs::PrivateKeyInfo;
        use bouncycastle_digest::sha2::{SHA224, SHA384, SHA512};
        use bouncycastle_digest::sha3::SHA3_512;

        fn check<H: MACHash, const KEY_LEN: usize>()
        where
            AESAlgorithm<KEY_LEN>: AESKeyLen<KEY_LEN>,
        {
            let password = Password::from_bytes(&[0x70; 32]).unwrap();
            let mut rng = DefaultRNG::default();
            let mut der_lens = alloc::vec::Vec::new();
            for salt in [&[7u8; 8][..], &[7u8; 130]] {
                for iterations in [MIN_ITERATIONS, 128] {
                    let mut scratch = [0u8; 512];
                    let encryptor = PBES2Encryptor::<H, KEY_LEN>::new(
                        &password, salt, iterations, &mut rng, &mut scratch,
                    )
                    .unwrap();
                    // Encodings of 21 to 52 octets: every length within two blocks.
                    for key_len in 1..=32usize {
                        let private_key = [0x5Au8; 32];
                        let info = PrivateKeyInfo {
                            version: 0,
                            private_key_algorithm: AlgorithmIdentifier::new(ID_PBKDF2),
                            private_key: OctetString::new(&private_key[..key_len]),
                            attributes: None,
                            public_key: None,
                        };
                        let der_len = Encode::encoded_len(&info).unwrap();
                        der_lens.push(der_len);
                        let expected = info.encrypt_out_len(&encryptor).unwrap();
                        let without = PBES2Encryptor::<H, KEY_LEN>::private_key_encrypt_out_len(
                            salt, iterations, der_len,
                        );
                        assert_eq!(without.unwrap(), expected, "{der_len} {iterations}");
                    }
                    // And what is written is that less the room for the key.
                    let info = PrivateKeyInfo {
                        version: 0,
                        private_key_algorithm: AlgorithmIdentifier::new(ID_PBKDF2),
                        private_key: OctetString::new(&[0x5A; 28]),
                        attributes: None,
                        public_key: None,
                    };
                    let der_len = Encode::encoded_len(&info).unwrap();
                    assert_eq!(der_len, 48);
                    let len = PBES2Encryptor::<H, KEY_LEN>::private_key_encrypt_out_len(
                        salt, iterations, der_len,
                    )
                    .unwrap();
                    let mut out = alloc::vec![0u8; len];
                    assert_eq!(info.encrypt_out(encryptor, &mut out).unwrap(), len - der_len);
                }
            }
            for multiple in [32, 48] {
                for len in [multiple - 1, multiple, multiple + 1] {
                    assert!(der_lens.contains(&len), "{len}");
                }
            }
        }
        check::<SHA224, 16>();
        check::<SHA224, 24>();
        check::<SHA224, 32>();
        check::<SHA256, 16>();
        check::<SHA256, 24>();
        check::<SHA256, 32>();
        check::<SHA384, 16>();
        check::<SHA384, 24>();
        check::<SHA384, 32>();
        check::<SHA512, 16>();
        check::<SHA512, 24>();
        check::<SHA512, 32>();
        check::<SHA3_512, 16>();
        check::<SHA3_512, 24>();
        check::<SHA3_512, 32>();
    }
}
