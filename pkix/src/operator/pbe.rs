//! Encryption under a password: [`PBES2Encryptor`] and [`PBES2Decryptor`] are the
//! [`PasswordEncryptor`] and [`PasswordDecryptor`] for PBES2 (RFC 8018 Section 6.2) with
//! PBKDF2 under HMAC over SHA-2 and AES in CBC.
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

use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait};
use bouncycastle_core::traits::RNG;
use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512};

use crate::PKIXError;
use crate::asn1::{Asn1, Config, OID, OctetString, oid};
use crate::operator::aes::{
    AESAlgorithm, AESInputDecryptor, AESInputDecryptorProvider, AESKeyLen, AESMode,
    AESOutputEncryptor,
};
use crate::operator::mac::{
    DEFAULT_MAX_ITERATIONS, ID_PBKDF2, MACHash, MAX_MAC_LEN, MIN_ITERATIONS, PBKDF2_params,
    PBKDF2AlgorithmIdentifier, PBKDF2Salt, SHA2, identifier_in, pbkdf2_key, with_null,
};
use crate::operator::oid::{ID_AES128_CBC, ID_AES192_CBC, ID_AES256_CBC};
use crate::operator::{
    InputDecryptor, InputDecryptorProvider, OutputEncryptor, PasswordDecryptor, PasswordEncryptor,
    zeroized_on_error,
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
    /// from `rng`. The parameters are encoded into `scratch`, which must hold them: the
    /// salt and about a hundred octets more.
    ///
    /// # Errors
    /// [`PKIXError::InvalidForCreation`] for fewer than [`MIN_ITERATIONS`],
    /// [`PKIXError::KDF`] if the derivation refuses, [`PKIXError::Cipher`] if `rng` fails,
    /// and [`PKIXError::ASN1`] if `scratch` is too small.
    pub fn new(
        password: &(impl KeyMaterialTrait + ?Sized),
        salt: &[u8],
        iterations: NonZeroU32,
        rng: &mut dyn RNG,
        scratch: &'s mut [u8],
    ) -> Result<Self, PKIXError> {
        if iterations.get() < MIN_ITERATIONS {
            return Err(PKIXError::InvalidForCreation("fewer than MIN_ITERATIONS iterations"));
        }
        let dk = pbkdf2_key::<H>(password, salt, iterations, KEY_LEN)?;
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
                    iteration_count: iterations.get(),
                    key_length: Some(KEY_LEN as u32),
                    prf: Some(with_null(H::HMAC_ID)),
                },
            },
            encryption_scheme: cipher.algorithm_identifier(),
        };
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

/// A [`PasswordDecryptor`] for PBES2 with the parameters the structure names: PBKDF2 under
/// HMAC with SHA-2, a specified salt, and AES in CBC at any of its key lengths. An
/// iteration count above the decryptor's maximum is refused, and so is a `keyLength` that
/// is not the cipher's.
pub struct PBES2Decryptor<'k, K: KeyMaterialTrait + ?Sized> {
    password: &'k K,
    max_iterations: u32,
}

impl<'k, K: KeyMaterialTrait + ?Sized> PBES2Decryptor<'k, K> {
    /// A decryptor over `password`, accepting up to
    /// [`DEFAULT_MAX_ITERATIONS`].
    pub const fn new(password: &'k K) -> Self {
        PBES2Decryptor { password, max_iterations: DEFAULT_MAX_ITERATIONS }
    }

    /// Accepts up to `max_iterations`: the work a message may ask of this decryptor.
    pub const fn with_max_iterations(mut self, max_iterations: u32) -> Self {
        self.max_iterations = max_iterations;
        self
    }

    fn decrypt(
        &self,
        algorithm: &AlgorithmIdentifier<'_>,
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, PKIXError> {
        if algorithm.algorithm != ID_PBES2 {
            return Err(PKIXError::AlgorithmMismatch);
        }
        let Some(AlgorithmParameters::Unknown(parameters)) = &algorithm.parameters else {
            return Err(PKIXError::AlgorithmMismatch);
        };
        let parameters = parameters.decode_as::<PBES2_params<'_>>(&Config::DER)?;
        let kdf = &parameters.key_derivation_func;
        if kdf.algorithm != ID_PBKDF2 {
            return Err(PKIXError::AlgorithmMismatch);
        }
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

impl<K: KeyMaterialTrait + ?Sized> PasswordDecryptor for PBES2Decryptor<'_, K> {
    fn decrypt_out(
        &self,
        algorithm: &AlgorithmIdentifier<'_>,
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, PKIXError> {
        zeroized_on_error(out, |out| self.decrypt(algorithm, ciphertext, out))
    }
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
    use bouncycastle_core::key_material::KeyType;
    use bouncycastle_core::security_strength::SecurityStrength;
    use bouncycastle_digest::sha2::SHA256;
    use bouncycastle_rng::DefaultRNG;

    /// The content-encryption key derived from a password claims no strength on either side,
    /// even when the password was typed as a key at its length's strength.
    #[test]
    fn a_password_derived_content_key_claims_no_strength() {
        let password = KeyMaterial::<32>::from_bytes_as_type(&[0x70; 32], KeyType::MACKey).unwrap();
        assert_eq!(password.security_strength(), SecurityStrength::_256bit);
        let iterations = NonZeroU32::new(MIN_ITERATIONS).unwrap();
        let mut rng = DefaultRNG::default();
        let mut scratch = [0u8; 256];
        let encryptor = PBES2Encryptor::<SHA256, 32>::new(
            &password, &[7; 16], iterations, &mut rng, &mut scratch,
        )
        .unwrap();
        assert_eq!(encryptor.cipher.key_strength(), SecurityStrength::None);

        let dk = pbkdf2_key::<SHA256>(&password, &[7; 16], iterations, 32).unwrap();
        assert_eq!(dk.security_strength(), SecurityStrength::None);
        let provider = AESInputDecryptorProvider::new();
        let scheme = encryptor.cipher.algorithm_identifier();
        let decryptor = decryptor(&provider, &scheme, &dk).unwrap();
        assert_eq!(decryptor.key_strength(), SecurityStrength::None);
    }
}
