//! The AES operators: content encryption in CBC, CFB and CFB8, authenticated content
//! encryption in GCM, and the AES key wrap, with the identifiers RFC 3565, RFC 5084 and
//! NIST's AES module give them.

use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_core::hazmat::BlockPermutation;
use bouncycastle_core::hazmat::SymmetricIVEncryptionKey;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::symmetric_key::{
    AEADDeclaredDecryptionKey, AEADDeclaredEncryptionKey, AEADDecryptionKey, AEADEncryptionKey,
    FromKeyMaterial, KeyStrength, KeyUnwrappingKey, KeyWrappingKey, SymmetricDecryptionKey,
    SymmetricEncryptionKey,
};
use bouncycastle_core::traits::RNG;
use bouncycastle_core::traits::{
    AEADCipherDecryptor, AEADCipherEncryptor, SymmetricCipherDecryptor, SymmetricCipherEncryptor,
};
use bouncycastle_symmetric::Decrypting;
use bouncycastle_symmetric::aes::{AES128Key, AES192Key, AES256Key};
use bouncycastle_symmetric::modes::{
    CBC, CCM, CFB, CFB8, GCM, GCM_NONCE_LEN, GCMWorker, KW, KWP, ModeNames,
};
use bouncycastle_symmetric::padding::PKCS7;

use crate::PKIXError;
use crate::asn1::{Any, Asn1, Config, OID, OctetString, encode_to_slice};
use crate::operator::oid;
use crate::operator::{
    AEADDecryptStream, AEADDecryptStreamKey, AEADEncryptStream, AEADEncryptStreamKey,
    DecryptStream, DecryptStreamKey, EncryptStream, EncryptStreamKey, InputAEADDecryptor,
    InputAEADDecryptorProvider, InputDecryptor, InputDecryptorProvider, KeyUnwrapper, KeyWrapper,
    OutputAEADEncryptor, OutputEncryptor,
};
use crate::x509::{AlgorithmIdentifier, AlgorithmParameters};

const BLOCK_LEN: usize = 16;

mod sealed {
    pub trait Sealed {}
}

/// An AES key length in octets, 16, 24 or 32, as [`AESAlgorithm<KEY_LEN>`](AESAlgorithm) carries it: the key
/// types and identifiers of that length.
pub trait AESKeyLen<const KEY_LEN: usize>: sealed::Sealed {
    /// The CBC key, padded as RFC 5652 Section 6.3 pads.
    type Cbc: FromKeyMaterial<KEY_LEN>
        + SymmetricIVEncryptionKey<KEY_LEN, BLOCK_LEN, BLOCK_LEN>
        + SymmetricDecryptionKey<KEY_LEN, BLOCK_LEN, BLOCK_LEN>;
    /// The CFB key, with 128-bit segments.
    type Cfb: FromKeyMaterial<KEY_LEN>
        + SymmetricIVEncryptionKey<KEY_LEN, BLOCK_LEN, 0>
        + SymmetricDecryptionKey<KEY_LEN, BLOCK_LEN, 0>;
    /// The CFB key, with 8-bit segments.
    type Cfb8: FromKeyMaterial<KEY_LEN>
        + SymmetricIVEncryptionKey<KEY_LEN, BLOCK_LEN, 0>
        + SymmetricDecryptionKey<KEY_LEN, BLOCK_LEN, 0>;
    /// The GCM key, with a tag of `TAG_LEN` octets.
    type Gcm<const TAG_LEN: usize>: FromKeyMaterial<KEY_LEN>
        + AEADEncryptionKey<KEY_LEN, GCM_NONCE_LEN, TAG_LEN, TAG_LEN>
        + AEADDecryptionKey<KEY_LEN, GCM_NONCE_LEN, TAG_LEN, TAG_LEN>;
    /// The CCM key, with a nonce of `NONCE_LEN` octets and a tag of `TAG_LEN`.
    type Ccm<const NONCE_LEN: usize, const TAG_LEN: usize>: FromKeyMaterial<KEY_LEN>
        + AEADDeclaredEncryptionKey<KEY_LEN, NONCE_LEN, TAG_LEN, TAG_LEN>
        + AEADDeclaredDecryptionKey<KEY_LEN, NONCE_LEN, TAG_LEN, TAG_LEN>;
    /// The key-wrap key.
    type Wrap: FromKeyMaterial<KEY_LEN> + KeyWrappingKey<KEY_LEN> + KeyUnwrappingKey<KEY_LEN>;
    /// The key-wrap-with-padding key.
    type WrapPad: FromKeyMaterial<KEY_LEN> + KeyWrappingKey<KEY_LEN> + KeyUnwrappingKey<KEY_LEN>;
    /// `id-aes*-CBC`.
    const CBC: OID<'static>;
    /// `id-aes*-CFB`.
    const CFB: OID<'static>;
    /// `id-aes*-GCM`.
    const GCM: OID<'static>;
    /// `id-aes*-CCM`.
    const CCM: OID<'static>;
    /// `id-aes*-wrap`.
    const WRAP: OID<'static>;
    /// `id-aes*-wrap-pad`.
    const WRAP_PAD: OID<'static>;
}

/// AES with a `KEY_LEN`-octet key.
pub struct AESAlgorithm<const KEY_LEN: usize>;

impl sealed::Sealed for AESAlgorithm<16> {}
impl AESKeyLen<16> for AESAlgorithm<16> {
    type Cbc = AES128Key<CBC<PKCS7>>;
    type Cfb = AES128Key<CFB>;
    type Cfb8 = AES128Key<CFB8>;
    type Gcm<const TAG_LEN: usize> = AES128Key<GCM<TAG_LEN>>;
    type Ccm<const NONCE_LEN: usize, const TAG_LEN: usize> = AES128Key<CCM<NONCE_LEN, TAG_LEN>>;
    type Wrap = AES128Key<KW>;
    type WrapPad = AES128Key<KWP>;
    const CBC: OID<'static> = oid::ID_AES128_CBC;
    const CFB: OID<'static> = oid::ID_AES128_CFB;
    const GCM: OID<'static> = oid::ID_AES128_GCM;
    const CCM: OID<'static> = oid::ID_AES128_CCM;
    const WRAP: OID<'static> = oid::ID_AES128_WRAP;
    const WRAP_PAD: OID<'static> = oid::ID_AES128_WRAP_PAD;
}

impl sealed::Sealed for AESAlgorithm<24> {}
impl AESKeyLen<24> for AESAlgorithm<24> {
    type Cbc = AES192Key<CBC<PKCS7>>;
    type Cfb = AES192Key<CFB>;
    type Cfb8 = AES192Key<CFB8>;
    type Gcm<const TAG_LEN: usize> = AES192Key<GCM<TAG_LEN>>;
    type Ccm<const NONCE_LEN: usize, const TAG_LEN: usize> = AES192Key<CCM<NONCE_LEN, TAG_LEN>>;
    type Wrap = AES192Key<KW>;
    type WrapPad = AES192Key<KWP>;
    const CBC: OID<'static> = oid::ID_AES192_CBC;
    const CFB: OID<'static> = oid::ID_AES192_CFB;
    const GCM: OID<'static> = oid::ID_AES192_GCM;
    const CCM: OID<'static> = oid::ID_AES192_CCM;
    const WRAP: OID<'static> = oid::ID_AES192_WRAP;
    const WRAP_PAD: OID<'static> = oid::ID_AES192_WRAP_PAD;
}

impl sealed::Sealed for AESAlgorithm<32> {}
impl AESKeyLen<32> for AESAlgorithm<32> {
    type Cbc = AES256Key<CBC<PKCS7>>;
    type Cfb = AES256Key<CFB>;
    type Cfb8 = AES256Key<CFB8>;
    type Gcm<const TAG_LEN: usize> = AES256Key<GCM<TAG_LEN>>;
    type Ccm<const NONCE_LEN: usize, const TAG_LEN: usize> = AES256Key<CCM<NONCE_LEN, TAG_LEN>>;
    type Wrap = AES256Key<KW>;
    type WrapPad = AES256Key<KWP>;
    const CBC: OID<'static> = oid::ID_AES256_CBC;
    const CFB: OID<'static> = oid::ID_AES256_CFB;
    const GCM: OID<'static> = oid::ID_AES256_GCM;
    const CCM: OID<'static> = oid::ID_AES256_CCM;
    const WRAP: OID<'static> = oid::ID_AES256_WRAP;
    const WRAP_PAD: OID<'static> = oid::ID_AES256_WRAP_PAD;
}

/// The mode a content is encrypted in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AESMode {
    /// Cipher block chaining, padded as RFC 5652 Section 6.3 pads; `id-aes*-CBC` with the IV
    /// as its parameters (RFC 3565 Section 4.1).
    CBC,
    /// Cipher feedback with 128-bit segments; `id-aes*-CFB` with `numberOfBits` 128.
    CFB,
    /// Cipher feedback with 8-bit segments; `id-aes*-CFB` with `numberOfBits` 8.
    CFB8,
}

/// `CFBParameters ::= SEQUENCE { aes-IV AES-IV, numberOfBits NumberOfBits }`, with `AES-IV ::=
/// OCTET STRING (SIZE(16))` and `NumberOfBits ::= INTEGER(1..128)` (NIST's AES module).
#[derive(Asn1)]
struct CfbParameters<'a> {
    aes_iv: OctetString<'a>,
    number_of_bits: u8,
}

/// The longest parameters: `CFBParameters` with `numberOfBits` 128, a two-octet INTEGER.
const PARAMS_CAPACITY: usize = 24;

fn key_error(_: bouncycastle_core::errors::KeyMaterialError) -> PKIXError {
    PKIXError::Cipher(SymmetricCipherError::GenericError("not a key of this length"))
}

/// `key` as the material of `K`, at `strength` where that is below what its length carries.
fn key_material<K: FromKeyMaterial<N>, const N: usize>(
    key: &[u8],
    strength: SecurityStrength,
) -> Result<KeyMaterial<N>, PKIXError> {
    let mut key = KeyMaterial::<N>::from_bytes_as_type(key, K::KEY_TYPE).map_err(key_error)?;
    if key.security_strength() > strength {
        key.set_security_strength(strength).map_err(key_error)?;
    }
    Ok(key)
}

/// An [`OutputEncryptor`] over AES with a `KEY_LEN`-octet key: it draws the
/// content-encryption key and the IV when it is made.
pub struct AESOutputEncryptor<const KEY_LEN: usize> {
    key: KeyMaterial<KEY_LEN>,
    iv: [u8; BLOCK_LEN],
    mode: AESMode,
    params: [u8; PARAMS_CAPACITY],
    params_len: usize,
}

/// [`AESOutputEncryptor`] with an AES-128 key.
pub type AES128OutputEncryptor = AESOutputEncryptor<16>;
/// [`AESOutputEncryptor`] with an AES-256 key.
pub type AES256OutputEncryptor = AESOutputEncryptor<32>;

impl<const KEY_LEN: usize> AESOutputEncryptor<KEY_LEN>
where
    AESAlgorithm<KEY_LEN>: AESKeyLen<KEY_LEN>,
{
    /// An encryptor in `mode`, with a fresh key and IV from `rng`.
    ///
    /// # Errors
    /// [`PKIXError::Cipher`] if `rng` fails.
    pub fn new(mode: AESMode, rng: &mut dyn RNG) -> Result<Self, PKIXError> {
        let key_type = <<AESAlgorithm<KEY_LEN> as AESKeyLen<KEY_LEN>>::Cbc as FromKeyMaterial<
            KEY_LEN,
        >>::KEY_TYPE;
        let key =
            KeyMaterial::<KEY_LEN>::from_rng_as_type(rng, KEY_LEN, key_type).map_err(key_error)?;
        Self::with_key(mode, key, rng)
    }

    /// An encryptor in `mode` under `key`, a key derived for the one message, which has
    /// `strength` and no more, with a fresh IV from `rng`.
    #[cfg(feature = "pbe")]
    pub(crate) fn from_key_bytes(
        mode: AESMode,
        key: &[u8],
        strength: SecurityStrength,
        rng: &mut dyn RNG,
    ) -> Result<Self, PKIXError> {
        let key = key_material::<<AESAlgorithm<KEY_LEN> as AESKeyLen<KEY_LEN>>::Cbc, KEY_LEN>(
            key, strength,
        )?;
        Self::with_key(mode, key, rng)
    }

    /// What the content-encryption key claims.
    #[cfg(all(test, feature = "pbe"))]
    pub(crate) fn key_strength(&self) -> SecurityStrength {
        self.key.security_strength()
    }

    fn with_key(
        mode: AESMode,
        key: KeyMaterial<KEY_LEN>,
        rng: &mut dyn RNG,
    ) -> Result<Self, PKIXError> {
        let mut iv = [0u8; BLOCK_LEN];
        rng.next_bytes_out(&mut iv)
            .map_err(|_| PKIXError::Cipher(SymmetricCipherError::GenericError("the RNG failed")))?;
        let mut params = [0u8; PARAMS_CAPACITY];
        let params_len = match mode {
            AESMode::CBC => encode_to_slice(&OctetString::new(&iv), &mut params)?.len(),
            AESMode::CFB | AESMode::CFB8 => {
                let number_of_bits = if mode == AESMode::CFB { 128 } else { 8 };
                let parameters = CfbParameters { aes_iv: OctetString::new(&iv), number_of_bits };
                encode_to_slice(&parameters, &mut params)?.len()
            }
        };
        Ok(AESOutputEncryptor { key, iv, mode, params, params_len })
    }

    /// With the IV alone as the parameters, whatever the mode: for `id-aes*-CFB` that is
    /// not NIST's `CFBParameters`, and loses the segment size, but it is the form OpenSSL
    /// and Bouncy Castle Java write and the only one they read.
    ///
    /// # Errors
    /// [`PKIXError::ASN1`] never in practice: the buffer holds an IV.
    pub fn with_bare_iv(mut self) -> Result<Self, PKIXError> {
        self.params = [0u8; PARAMS_CAPACITY];
        self.params_len = encode_to_slice(&OctetString::new(&self.iv), &mut self.params)?.len();
        Ok(self)
    }
}

impl<const KEY_LEN: usize> OutputEncryptor for AESOutputEncryptor<KEY_LEN>
where
    AESAlgorithm<KEY_LEN>: AESKeyLen<KEY_LEN>,
{
    fn algorithm_identifier(&self) -> AlgorithmIdentifier<'_> {
        let algorithm = match self.mode {
            AESMode::CBC => <AESAlgorithm<KEY_LEN> as AESKeyLen<KEY_LEN>>::CBC,
            AESMode::CFB | AESMode::CFB8 => <AESAlgorithm<KEY_LEN> as AESKeyLen<KEY_LEN>>::CFB,
        };
        let der = self.params.get(..self.params_len).unwrap_or(&[]);
        // `der` is the one value `new` encoded, so this is always `Some`.
        let parameters = Any::from_der(der).ok().map(AlgorithmParameters::Unknown);
        AlgorithmIdentifier { algorithm, parameters }
    }

    type StreamKey = AESEncryptStreamKey<KEY_LEN>;

    fn stream_key(&self) -> Result<Self::StreamKey, PKIXError> {
        Ok(AESEncryptStreamKey { cipher: ModeKey::new(self.mode, &self.key)?, iv: self.iv })
    }

    fn key(&self) -> &[u8] {
        self.key.ref_to_bytes()
    }

    fn encrypted_len(&self, plaintext_len: usize) -> usize {
        match self.mode {
            // RFC 5652 Section 6.3: padded with k - (lth mod k) octets, a whole block when
            // the length is already a multiple.
            AESMode::CBC => (plaintext_len / BLOCK_LEN + 1) * BLOCK_LEN,
            AESMode::CFB | AESMode::CFB8 => plaintext_len,
        }
    }

    fn encrypt_out(self, plaintext: &[u8], out: &mut [u8]) -> Result<usize, PKIXError> {
        fn run<K, const N: usize, const F: usize>(
            key: &KeyMaterial<N>,
            iv: &[u8; BLOCK_LEN],
            plaintext: &[u8],
            out: &mut [u8],
        ) -> Result<usize, PKIXError>
        where
            K: FromKeyMaterial<N> + SymmetricIVEncryptionKey<N, BLOCK_LEN, F>,
        {
            // The key is taken at the strength it has: a derived one may be below AES's.
            let key = K::from_key_material_allow_weak(key)?;
            Ok(key.encrypt_iv_out(iv, plaintext, out)?)
        }
        let len = self.encrypted_len(plaintext.len());
        let out = out.get_mut(..len).ok_or(PKIXError::Cipher(
            SymmetricCipherError::GenericError("the output is shorter than the ciphertext"),
        ))?;
        match self.mode {
            AESMode::CBC => {
                run::<<AESAlgorithm<KEY_LEN> as AESKeyLen<KEY_LEN>>::Cbc, KEY_LEN, BLOCK_LEN>(
                    &self.key, &self.iv, plaintext, out,
                )
            }
            AESMode::CFB => run::<<AESAlgorithm<KEY_LEN> as AESKeyLen<KEY_LEN>>::Cfb, KEY_LEN, 0>(
                &self.key, &self.iv, plaintext, out,
            ),
            AESMode::CFB8 => {
                run::<<AESAlgorithm<KEY_LEN> as AESKeyLen<KEY_LEN>>::Cfb8, KEY_LEN, 0>(
                    &self.key, &self.iv, plaintext, out,
                )
            }
        }
    }
}

/// The [`InputDecryptorProvider`] for AES in CBC, CFB and CFB8, at the three key lengths.
///
/// `id-aes*-CFB` is read with NIST's `CFBParameters`, whose `numberOfBits` says which CFB it
/// is. OpenSSL and Bouncy Castle Java write a bare `AES-IV` as its parameters instead, which
/// is not NIST's syntax and does not say: OpenSSL does so for both segment sizes. Such an
/// identifier is taken as 128-bit segments by [`new`](Self::new), as Bouncy Castle Java
/// takes it, and as 8-bit segments by [`bare_iv_as_cfb8`](Self::bare_iv_as_cfb8).
///
/// As the [`InputAEADDecryptorProvider`] for AES-GCM it takes the tag's length from
/// `aes-ICVlen`, which nothing in the message authenticates, so a tag can be cut down to the
/// shortest the provider accepts by whoever carries the message: 12 octets, RFC 5084's
/// default, unless [`with_min_gcm_tag_len`](Self::with_min_gcm_tag_len) asks for more.
pub struct AESInputDecryptorProvider {
    bare_iv_cfb: AESMode,
    min_gcm_tag_len: usize,
}

impl AESInputDecryptorProvider {
    /// The provider, reading `id-aes*-CFB` with a bare IV as 128-bit segments.
    pub const fn new() -> Self {
        AESInputDecryptorProvider { bare_iv_cfb: AESMode::CFB, min_gcm_tag_len: MIN_GCM_TAG_LEN }
    }

    /// The provider, reading `id-aes*-CFB` with a bare IV as 8-bit segments.
    pub const fn bare_iv_as_cfb8() -> Self {
        AESInputDecryptorProvider { bare_iv_cfb: AESMode::CFB8, min_gcm_tag_len: MIN_GCM_TAG_LEN }
    }

    /// The provider refusing an AES-GCM tag of fewer than `octets`, 12 to 16, as
    /// [`PKIXError::NotAcceptedByPolicy`]: 16 for a recipient whose senders write the whole
    /// tag. SP 800-38D Section 5.2.1.2 has "A single, fixed value for t from among the
    /// supported choices shall be associated with each key", and it is the sender that
    /// chose it.
    ///
    /// # Errors
    /// [`PKIXError::InvalidForCreation`] if `octets` is not one of 12 to 16, the lengths
    /// `aes-ICVlen` is read with.
    pub const fn with_min_gcm_tag_len(mut self, octets: usize) -> Result<Self, PKIXError> {
        if octets < MIN_GCM_TAG_LEN || octets > GCM_TAG_LEN {
            return Err(PKIXError::InvalidForCreation("a least GCM tag length is 12 to 16 octets"));
        }
        self.min_gcm_tag_len = octets;
        Ok(self)
    }
}

/// The shortest tag `AES-GCM-ICVlen ::= INTEGER (12 | 13 | 14 | 15 | 16)` has (RFC 5084
/// Section 3.2).
const MIN_GCM_TAG_LEN: usize = 12;

impl Default for AESInputDecryptorProvider {
    fn default() -> Self {
        Self::new()
    }
}

/// The [`InputDecryptor`] of [`AESInputDecryptorProvider`].
pub struct AESInputDecryptor<'k> {
    key: &'k [u8],
    /// What the key claims: its length's strength, unless its maker says less.
    strength: SecurityStrength,
    iv: [u8; BLOCK_LEN],
    mode: AESMode,
}

fn iv_of(octets: &OctetString<'_>) -> Result<[u8; BLOCK_LEN], PKIXError> {
    <[u8; BLOCK_LEN]>::try_from(octets.as_bytes()).map_err(|_| PKIXError::AlgorithmMismatch)
}

impl InputDecryptorProvider for AESInputDecryptorProvider {
    type Decryptor<'k> = AESInputDecryptor<'k>;

    fn get<'k>(
        &'k self,
        algorithm: &AlgorithmIdentifier<'_>,
        key: &'k [u8],
    ) -> Result<AESInputDecryptor<'k>, PKIXError> {
        let id = &algorithm.algorithm;
        let (key_len, cbc) = if *id == oid::ID_AES128_CBC {
            (16, true)
        } else if *id == oid::ID_AES192_CBC {
            (24, true)
        } else if *id == oid::ID_AES256_CBC {
            (32, true)
        } else if *id == oid::ID_AES128_CFB {
            (16, false)
        } else if *id == oid::ID_AES192_CFB {
            (24, false)
        } else if *id == oid::ID_AES256_CFB {
            (32, false)
        } else {
            return Err(PKIXError::AlgorithmMismatch);
        };
        let Some(AlgorithmParameters::Unknown(parameters)) = &algorithm.parameters else {
            return Err(PKIXError::AlgorithmMismatch);
        };
        let bare_iv = parameters.decode_as::<OctetString<'_>>(&Config::DER);
        let (iv, mode) = match (cbc, bare_iv) {
            (true, Ok(iv)) => (iv_of(&iv)?, AESMode::CBC),
            (false, Ok(iv)) => (iv_of(&iv)?, self.bare_iv_cfb),
            (true, Err(_)) => return Err(PKIXError::AlgorithmMismatch),
            (false, Err(_)) => {
                let parameters: CfbParameters<'_> =
                    parameters.decode_as(&Config::DER).map_err(|_| PKIXError::AlgorithmMismatch)?;
                let mode = match parameters.number_of_bits {
                    128 => AESMode::CFB,
                    8 => AESMode::CFB8,
                    _ => return Err(PKIXError::AlgorithmMismatch),
                };
                (iv_of(&parameters.aes_iv)?, mode)
            }
        };
        if key.len() != key_len {
            return Err(PKIXError::Cipher(SymmetricCipherError::GenericError(
                "the key is not the algorithm's length",
            )));
        }
        let strength = SecurityStrength::from_bytes(key.len());
        Ok(AESInputDecryptor { key, strength, iv, mode })
    }

    type StreamKey = AESDecryptStreamKey;

    fn stream_key(
        &self,
        algorithm: &AlgorithmIdentifier<'_>,
        key: &[u8],
    ) -> Result<Self::StreamKey, PKIXError> {
        InputDecryptorProvider::get(self, algorithm, key)?.stream_key()
    }
}

impl AESInputDecryptor<'_> {
    /// The decryptor with its key at `strength`, for a key derived from a secret that has
    /// no more.
    #[cfg(feature = "pbe")]
    pub(crate) fn with_key_strength(mut self, strength: SecurityStrength) -> Self {
        self.strength = strength;
        self
    }

    /// What the key claims.
    #[cfg(all(test, feature = "pbe"))]
    pub(crate) fn key_strength(&self) -> SecurityStrength {
        self.strength
    }

    fn decrypt_at<const N: usize>(
        self,
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, PKIXError>
    where
        AESAlgorithm<N>: AESKeyLen<N>,
    {
        fn run<K, const N: usize, const F: usize>(
            (key, strength): (&[u8], SecurityStrength),
            iv: &[u8; BLOCK_LEN],
            ciphertext: &[u8],
            out: &mut [u8],
        ) -> Result<usize, PKIXError>
        where
            K: FromKeyMaterial<N> + SymmetricDecryptionKey<N, BLOCK_LEN, F>,
        {
            let key = K::from_key_material_allow_weak(&key_material::<K, N>(key, strength)?)?;
            Ok(key.decrypt_out(iv, ciphertext, out)?)
        }
        let key = (self.key, self.strength);
        match self.mode {
            AESMode::CBC => run::<<AESAlgorithm<N> as AESKeyLen<N>>::Cbc, N, BLOCK_LEN>(
                key, &self.iv, ciphertext, out,
            ),
            AESMode::CFB => {
                run::<<AESAlgorithm<N> as AESKeyLen<N>>::Cfb, N, 0>(key, &self.iv, ciphertext, out)
            }
            AESMode::CFB8 => {
                run::<<AESAlgorithm<N> as AESKeyLen<N>>::Cfb8, N, 0>(key, &self.iv, ciphertext, out)
            }
        }
    }
}

impl AESInputDecryptor<'_> {
    fn stream_key(&self) -> Result<AESDecryptStreamKey, PKIXError> {
        fn at<const N: usize>(
            mode: AESMode,
            key: &[u8],
            strength: SecurityStrength,
        ) -> Result<ModeKey<N>, PKIXError>
        where
            AESAlgorithm<N>: AESKeyLen<N>,
        {
            ModeKey::new(mode, &key_material::<CbcKey<N>, N>(key, strength)?)
        }
        let cipher = match self.key.len() {
            16 => LenKey::K16(at::<16>(self.mode, self.key, self.strength)?),
            24 => LenKey::K24(at::<24>(self.mode, self.key, self.strength)?),
            _ => LenKey::K32(at::<32>(self.mode, self.key, self.strength)?),
        };
        Ok(AESDecryptStreamKey { cipher, iv: self.iv })
    }
}

impl InputDecryptor for AESInputDecryptor<'_> {
    fn decrypt_out(self, ciphertext: &[u8], out: &mut [u8]) -> Result<usize, PKIXError> {
        match self.key.len() {
            16 => self.decrypt_at::<16>(ciphertext, out),
            24 => self.decrypt_at::<24>(ciphertext, out),
            _ => self.decrypt_at::<32>(ciphertext, out),
        }
    }
}

/// `GCMParameters ::= SEQUENCE { aes-nonce OCTET STRING, aes-ICVlen AES-GCM-ICVlen DEFAULT
/// 12 }`, with `AES-GCM-ICVlen ::= INTEGER (12 | 13 | 14 | 15 | 16)` (RFC 5084 Section 3.2).
#[derive(Asn1)]
struct GcmParameters<'a> {
    aes_nonce: OctetString<'a>,
    #[asn1(default = 12)]
    aes_icv_len: u8,
}

/// The tag length written: the whole tag.
const GCM_TAG_LEN: usize = 16;

fn tag_failed() -> PKIXError {
    PKIXError::Cipher(SymmetricCipherError::AEADTagCheckFailed)
}

/// An [`OutputAEADEncryptor`] over AES-GCM with a `KEY_LEN`-octet key, a 12-octet nonce and
/// a 16-octet tag, as `id-aes*-GCM` with `GCMParameters` (RFC 5084 Section 3.2): it draws
/// the content-authenticated-encryption key and the nonce when it is made. The key is for
/// the one message.
#[allow(non_camel_case_types)]
pub struct AES_GCMOutputEncryptor<const KEY_LEN: usize> {
    key: KeyMaterial<KEY_LEN>,
    nonce: [u8; GCM_NONCE_LEN],
    params: [u8; PARAMS_CAPACITY],
    params_len: usize,
}

/// [`AES_GCMOutputEncryptor`] with an AES-128 key.
#[allow(non_camel_case_types)]
pub type AES128_GCMOutputEncryptor = AES_GCMOutputEncryptor<16>;
/// [`AES_GCMOutputEncryptor`] with an AES-256 key.
#[allow(non_camel_case_types)]
pub type AES256_GCMOutputEncryptor = AES_GCMOutputEncryptor<32>;

impl<const KEY_LEN: usize> AES_GCMOutputEncryptor<KEY_LEN>
where
    AESAlgorithm<KEY_LEN>: AESKeyLen<KEY_LEN>,
{
    /// An encryptor with a fresh key and nonce from `rng`.
    ///
    /// # Errors
    /// [`PKIXError::Cipher`] if `rng` fails.
    pub fn new(rng: &mut dyn RNG) -> Result<Self, PKIXError> {
        type Key<const N: usize> = <AESAlgorithm<N> as AESKeyLen<N>>::Gcm<GCM_TAG_LEN>;
        let key_type = <Key<KEY_LEN> as FromKeyMaterial<KEY_LEN>>::KEY_TYPE;
        let key =
            KeyMaterial::<KEY_LEN>::from_rng_as_type(rng, KEY_LEN, key_type).map_err(key_error)?;
        let mut nonce = [0u8; GCM_NONCE_LEN];
        rng.next_bytes_out(&mut nonce)
            .map_err(|_| PKIXError::Cipher(SymmetricCipherError::GenericError("the RNG failed")))?;
        let mut params = [0u8; PARAMS_CAPACITY];
        let parameters =
            GcmParameters { aes_nonce: OctetString::new(&nonce), aes_icv_len: GCM_TAG_LEN as u8 };
        let params_len = encode_to_slice(&parameters, &mut params)?.len();
        Ok(AES_GCMOutputEncryptor { key, nonce, params, params_len })
    }
}

impl<const KEY_LEN: usize> OutputAEADEncryptor for AES_GCMOutputEncryptor<KEY_LEN>
where
    AESAlgorithm<KEY_LEN>: AESKeyLen<KEY_LEN>,
{
    fn algorithm_identifier(&self) -> AlgorithmIdentifier<'_> {
        let der = self.params.get(..self.params_len).unwrap_or(&[]);
        // `der` is the one value `new` encoded, so this is always `Some`.
        let parameters = Any::from_der(der).ok().map(AlgorithmParameters::Unknown);
        AlgorithmIdentifier {
            algorithm: <AESAlgorithm<KEY_LEN> as AESKeyLen<KEY_LEN>>::GCM,
            parameters,
        }
    }

    type StreamKey = AES_GCMEncryptStreamKey<KEY_LEN>;

    fn stream_key(&self) -> Result<Self::StreamKey, PKIXError> {
        let key = GcmKey::<KEY_LEN, GCM_TAG_LEN>::from_key_material(&self.key)?;
        Ok(AES_GCMEncryptStreamKey { key, nonce: self.nonce })
    }

    fn key(&self) -> &[u8] {
        self.key.ref_to_bytes()
    }

    fn encrypted_len(&self, plaintext_len: usize) -> usize {
        plaintext_len
    }

    fn mac_len(&self) -> usize {
        GCM_TAG_LEN
    }

    fn encrypt_out(
        self,
        aad: &[&[u8]],
        plaintext: &[u8],
        out: &mut [u8],
        mac: &mut [u8],
    ) -> Result<usize, PKIXError> {
        let short = PKIXError::Cipher(SymmetricCipherError::GenericError(
            "the output is shorter than the ciphertext or the tag",
        ));
        let (Some(out), Some(mac)) = (out.get_mut(..plaintext.len()), mac.get_mut(..GCM_TAG_LEN))
        else {
            return Err(short);
        };
        let key =
            <<AESAlgorithm<KEY_LEN> as AESKeyLen<KEY_LEN>>::Gcm<GCM_TAG_LEN>>::from_key_material(
                &self.key,
            )?;
        let mut encryptor = key.create_encryptor_nonce(&self.nonce);
        for part in aad {
            encryptor.do_update_aad(part)?;
        }
        let written = encryptor.do_encrypt_out(plaintext, out)?;
        // GCM holds nothing back: the final is the tag alone.
        let mut last = [0u8; GCM_TAG_LEN];
        let (last_len, tag) = encryptor.do_encrypt_final_detached_out(&mut last)?;
        let rest = out.get_mut(written..written + last_len).ok_or(short)?;
        rest.copy_from_slice(last.get(..last_len).unwrap_or(&[]));
        mac.copy_from_slice(&tag);
        Ok(written + last_len)
    }
}

/// An [`InputAEADDecryptor`] over AES-GCM, for the key, nonce and tag length an
/// [`AESInputDecryptorProvider`] was given.
#[allow(non_camel_case_types)]
pub struct AES_GCMInputDecryptor<'k> {
    key: &'k [u8],
    nonce: [u8; GCM_NONCE_LEN],
    tag_len: usize,
}

/// AES-GCM at the three key lengths, with a 12-octet nonce, the one length the GCM here
/// takes, and a tag of 12 to 16 octets. A nonce or a tag of another length is
/// [`PKIXError::AlgorithmMismatch`], and a tag shorter than the provider's least
/// [`PKIXError::NotAcceptedByPolicy`].
impl InputAEADDecryptorProvider for AESInputDecryptorProvider {
    type Decryptor<'k> = AES_GCMInputDecryptor<'k>;

    fn get<'k>(
        &'k self,
        algorithm: &AlgorithmIdentifier<'_>,
        key: &'k [u8],
    ) -> Result<Self::Decryptor<'k>, PKIXError> {
        let oid = &algorithm.algorithm;
        let key_len = if *oid == oid::ID_AES128_GCM {
            16
        } else if *oid == oid::ID_AES192_GCM {
            24
        } else if *oid == oid::ID_AES256_GCM {
            32
        } else {
            return Err(PKIXError::AlgorithmMismatch);
        };
        // "the AlgorithmIdentifier parameters field MUST be present, and the parameters
        // field must contain a GCMParameter".
        let Some(AlgorithmParameters::Unknown(parameters)) = &algorithm.parameters else {
            return Err(PKIXError::AlgorithmMismatch);
        };
        let parameters: GcmParameters<'_> =
            parameters.decode_as(&Config::DER).map_err(|_| PKIXError::AlgorithmMismatch)?;
        let nonce: [u8; GCM_NONCE_LEN] =
            parameters.aes_nonce.as_bytes().try_into().map_err(|_| PKIXError::AlgorithmMismatch)?;
        let tag_len = usize::from(parameters.aes_icv_len);
        if !(MIN_GCM_TAG_LEN..=GCM_TAG_LEN).contains(&tag_len) {
            return Err(PKIXError::AlgorithmMismatch);
        }
        if tag_len < self.min_gcm_tag_len {
            return Err(PKIXError::NotAcceptedByPolicy);
        }
        if key.len() != key_len {
            return Err(PKIXError::Cipher(SymmetricCipherError::GenericError(
                "the key is not the algorithm's length",
            )));
        }
        Ok(AES_GCMInputDecryptor { key, nonce, tag_len })
    }

    type StreamKey = AES_GCMDecryptStreamKey;

    fn stream_key(
        &self,
        algorithm: &AlgorithmIdentifier<'_>,
        key: &[u8],
    ) -> Result<Self::StreamKey, PKIXError> {
        InputAEADDecryptorProvider::get(self, algorithm, key)?.stream_key()
    }
}

impl AES_GCMInputDecryptor<'_> {
    fn decrypt_at<const N: usize, const T: usize>(
        self,
        aad: &[&[u8]],
        ciphertext: &[u8],
        mac: &[u8],
        out: &mut [u8],
    ) -> Result<usize, PKIXError>
    where
        AESAlgorithm<N>: AESKeyLen<N>,
    {
        type Key<const N: usize, const T: usize> = <AESAlgorithm<N> as AESKeyLen<N>>::Gcm<T>;
        let short = PKIXError::Cipher(SymmetricCipherError::GenericError(
            "the output is shorter than the ciphertext",
        ));
        let mac: &[u8; T] = mac.try_into().map_err(|_| PKIXError::AlgorithmMismatch)?;
        let out = out.get_mut(..ciphertext.len()).ok_or(short)?;
        let key = Key::<N, T>::from_key_material(&key_material::<Key<N, T>, N>(
            self.key,
            SecurityStrength::from_bytes(N),
        )?)?;
        let mut decryptor = key.create_decryptor(&self.nonce);
        for part in aad {
            decryptor.do_update_aad(part)?;
        }
        let result = (|| {
            let written = decryptor.do_decrypt_out(ciphertext, out)?;
            let mut last = [0u8; T];
            let last_len = decryptor.do_decrypt_final_detached_out(mac, &mut last)?;
            let rest = out.get_mut(written..written + last_len).ok_or(tag_failed())?;
            rest.copy_from_slice(last.get(..last_len).unwrap_or(&[]));
            Ok(written + last_len)
        })();
        // "If the integrity verification fails, the receiver MUST destroy all of the
        // plaintext of the content."
        if result.is_err() {
            out.fill(0);
        }
        result
    }

    fn decrypt_with_key<const N: usize>(
        self,
        aad: &[&[u8]],
        ciphertext: &[u8],
        mac: &[u8],
        out: &mut [u8],
    ) -> Result<usize, PKIXError>
    where
        AESAlgorithm<N>: AESKeyLen<N>,
    {
        match self.tag_len {
            12 => self.decrypt_at::<N, 12>(aad, ciphertext, mac, out),
            13 => self.decrypt_at::<N, 13>(aad, ciphertext, mac, out),
            14 => self.decrypt_at::<N, 14>(aad, ciphertext, mac, out),
            15 => self.decrypt_at::<N, 15>(aad, ciphertext, mac, out),
            _ => self.decrypt_at::<N, 16>(aad, ciphertext, mac, out),
        }
    }
}

impl AES_GCMInputDecryptor<'_> {
    fn stream_key(&self) -> Result<AES_GCMDecryptStreamKey, PKIXError> {
        fn at<const T: usize>(key: &[u8]) -> Result<GcmLenKey<T>, PKIXError> {
            fn of<const N: usize, const T: usize>(key: &[u8]) -> Result<GcmKey<N, T>, PKIXError>
            where
                AESAlgorithm<N>: AESKeyLen<N>,
            {
                Ok(GcmKey::<N, T>::from_key_material(&key_material::<GcmKey<N, T>, N>(
                    key,
                    SecurityStrength::from_bytes(N),
                )?)?)
            }
            Ok(match key.len() {
                16 => GcmLenKey::K16(of::<16, T>(key)?),
                24 => GcmLenKey::K24(of::<24, T>(key)?),
                _ => GcmLenKey::K32(of::<32, T>(key)?),
            })
        }
        let key = match self.tag_len {
            12 => GcmTagKey::T12(at::<12>(self.key)?),
            13 => GcmTagKey::T13(at::<13>(self.key)?),
            14 => GcmTagKey::T14(at::<14>(self.key)?),
            15 => GcmTagKey::T15(at::<15>(self.key)?),
            _ => GcmTagKey::T16(at::<16>(self.key)?),
        };
        Ok(AES_GCMDecryptStreamKey { key, nonce: self.nonce })
    }
}

impl InputAEADDecryptor for AES_GCMInputDecryptor<'_> {
    fn decrypt_out(
        self,
        aad: &[&[u8]],
        ciphertext: &[u8],
        mac: &[u8],
        out: &mut [u8],
    ) -> Result<usize, PKIXError> {
        match self.key.len() {
            16 => self.decrypt_with_key::<16>(aad, ciphertext, mac, out),
            24 => self.decrypt_with_key::<24>(aad, ciphertext, mac, out),
            _ => self.decrypt_with_key::<32>(aad, ciphertext, mac, out),
        }
    }
}

/// The AES key wrap (RFC 3394) under a `KEK_LEN`-octet key-encryption key, as `id-aes*-wrap`
/// with no parameters (RFC 3565 Section 2.3.2): a [`KeyWrapper`] and a [`KeyUnwrapper`].
pub struct AESKeyWrap<const KEK_LEN: usize>
where
    AESAlgorithm<KEK_LEN>: AESKeyLen<KEK_LEN>,
{
    kek: <AESAlgorithm<KEK_LEN> as AESKeyLen<KEK_LEN>>::Wrap,
}

/// [`AESKeyWrap`] under an AES-128 key-encryption key.
pub type AES128KeyWrap = AESKeyWrap<16>;
/// [`AESKeyWrap`] under an AES-256 key-encryption key.
pub type AES256KeyWrap = AESKeyWrap<32>;

impl<const KEK_LEN: usize> AESKeyWrap<KEK_LEN>
where
    AESAlgorithm<KEK_LEN>: AESKeyLen<KEK_LEN>,
{
    /// The key wrap under `kek`.
    ///
    /// # Errors
    /// [`PKIXError::Cipher`] if `kek` is not a key the key wrap takes.
    pub fn from_key_material(kek: &KeyMaterial<KEK_LEN>) -> Result<Self, PKIXError> {
        Ok(AESKeyWrap { kek: FromKeyMaterial::from_key_material(kek)? })
    }

    /// The key wrap under a `kek` that may claim less than its length, a key derived from
    /// a weaker secret for one: it is taken at the strength it has, which
    /// [`security_strength`](KeyStrength::security_strength) reports.
    ///
    /// # Errors
    /// [`PKIXError::Cipher`] if `kek` is not a key the key wrap takes.
    pub fn from_key_material_allow_weak(kek: &KeyMaterial<KEK_LEN>) -> Result<Self, PKIXError> {
        Ok(AESKeyWrap { kek: FromKeyMaterial::from_key_material_allow_weak(kek)? })
    }
}

impl<const KEK_LEN: usize> KeyStrength for AESKeyWrap<KEK_LEN>
where
    AESAlgorithm<KEK_LEN>: AESKeyLen<KEK_LEN>,
{
    fn security_strength(&self) -> SecurityStrength {
        self.kek.security_strength()
    }
}

impl<const KEK_LEN: usize> KeyWrapper for AESKeyWrap<KEK_LEN>
where
    AESAlgorithm<KEK_LEN>: AESKeyLen<KEK_LEN>,
{
    fn algorithm_identifier(&self) -> AlgorithmIdentifier<'static> {
        AlgorithmIdentifier::new(<AESAlgorithm<KEK_LEN> as AESKeyLen<KEK_LEN>>::WRAP)
    }

    fn wrapped_len(&self, key_len: usize) -> usize {
        self.kek.wrap_out_len(key_len)
    }

    fn wrap_out(&self, _rng: &mut dyn RNG, key: &[u8], out: &mut [u8]) -> Result<usize, PKIXError> {
        Ok(self.kek.wrap_out(key, out)?)
    }
}

impl<const KEK_LEN: usize> KeyUnwrapper for AESKeyWrap<KEK_LEN>
where
    AESAlgorithm<KEK_LEN>: AESKeyLen<KEK_LEN>,
{
    fn unwrap_out(
        &self,
        algorithm: &AlgorithmIdentifier<'_>,
        wrapped: &[u8],
        out: &mut [u8],
    ) -> Result<usize, PKIXError> {
        // Nothing stale is left where a key is looked for, whichever way this returns.
        out.fill(0);
        // "In all cases the parameters field MUST be absent."
        if *algorithm != KeyWrapper::algorithm_identifier(self) {
            return Err(PKIXError::AlgorithmMismatch);
        }
        Ok(self.kek.unwrap_out(wrapped, out)?)
    }
}

type CbcKey<const N: usize> = <AESAlgorithm<N> as AESKeyLen<N>>::Cbc;
type CfbKey<const N: usize> = <AESAlgorithm<N> as AESKeyLen<N>>::Cfb;
type Cfb8Key<const N: usize> = <AESAlgorithm<N> as AESKeyLen<N>>::Cfb8;
type GcmKey<const N: usize, const T: usize> = <AESAlgorithm<N> as AESKeyLen<N>>::Gcm<T>;
type Enc<'k, K, const N: usize, const F: usize> =
    <K as SymmetricEncryptionKey<N, BLOCK_LEN, F>>::Encryptor<'k>;
type Dec<'k, K, const N: usize, const F: usize> =
    <K as SymmetricDecryptionKey<N, BLOCK_LEN, F>>::Decryptor<'k>;
type GcmEnc<'k, const N: usize, const T: usize> =
    <GcmKey<N, T> as AEADEncryptionKey<N, GCM_NONCE_LEN, T, T>>::Encryptor<'k>;
type GcmDec<'k, const N: usize, const T: usize> =
    <GcmKey<N, T> as AEADDecryptionKey<N, GCM_NONCE_LEN, T, T>>::Decryptor<'k>;

fn short() -> PKIXError {
    PKIXError::Cipher(SymmetricCipherError::GenericError("the output is too short"))
}

/// The front of `out`, `len` octets of it.
fn front(out: &mut [u8], len: usize) -> Result<&mut [u8], PKIXError> {
    out.get_mut(..len).ok_or_else(short)
}

fn encrypt_update<S, const I: usize, const F: usize>(
    stream: &mut S,
    plaintext: &[u8],
    out: &mut [u8],
) -> Result<usize, PKIXError>
where
    S: SymmetricCipherEncryptor<I, F>,
{
    let out = front(out, stream.do_encrypt_out_len(plaintext.len()))?;
    Ok(stream.do_encrypt_out(plaintext, out)?)
}

fn encrypt_finish<S, const I: usize, const F: usize>(
    stream: S,
    out: &mut [u8],
) -> Result<usize, PKIXError>
where
    S: SymmetricCipherEncryptor<I, F>,
{
    let mut last = [0u8; F];
    let len = stream.do_encrypt_final_out(&mut last)?;
    front(out, len)?.copy_from_slice(last.get(..len).unwrap_or(&[]));
    Ok(len)
}

fn decrypt_update<S, const I: usize, const F: usize>(
    stream: &mut S,
    ciphertext: &[u8],
    out: &mut [u8],
) -> Result<usize, PKIXError>
where
    S: SymmetricCipherDecryptor<I, F>,
{
    let out = front(out, stream.do_decrypt_out_len(ciphertext.len()))?;
    Ok(stream.do_decrypt_out(ciphertext, out)?)
}

fn decrypt_finish<S, const I: usize, const F: usize>(
    stream: S,
    out: &mut [u8],
) -> Result<usize, PKIXError>
where
    S: SymmetricCipherDecryptor<I, F>,
{
    let mut last = [0u8; F];
    let len = stream.do_decrypt_final_out(&mut last)?;
    let copied = front(out, len).map(|out| out.copy_from_slice(last.get(..len).unwrap_or(&[])));
    last.fill(0);
    copied.map(|()| len)
}

/// One key under one of the three modes.
enum ModeKey<const N: usize>
where
    AESAlgorithm<N>: AESKeyLen<N>,
{
    Cbc(CbcKey<N>),
    Cfb(CfbKey<N>),
    Cfb8(Cfb8Key<N>),
}

impl<const N: usize> ModeKey<N>
where
    AESAlgorithm<N>: AESKeyLen<N>,
{
    fn new(mode: AESMode, key: &KeyMaterial<N>) -> Result<Self, PKIXError> {
        Ok(match mode {
            // The key is taken at the strength it has: a derived one may be below AES's.
            AESMode::CBC => ModeKey::Cbc(CbcKey::<N>::from_key_material_allow_weak(key)?),
            AESMode::CFB => ModeKey::Cfb(CfbKey::<N>::from_key_material_allow_weak(key)?),
            AESMode::CFB8 => ModeKey::Cfb8(Cfb8Key::<N>::from_key_material_allow_weak(key)?),
        })
    }

    fn decrypt_stream(&self, iv: &[u8; BLOCK_LEN]) -> ModeDec<'_, N> {
        match self {
            ModeKey::Cbc(key) => ModeDec::Cbc(key.create_decryptor(iv)),
            ModeKey::Cfb(key) => ModeDec::Cfb(key.create_decryptor(iv)),
            ModeKey::Cfb8(key) => ModeDec::Cfb8(key.create_decryptor(iv)),
        }
    }
}

/// The streaming cipher of an [`AESOutputEncryptor`].
pub struct AESEncryptStreamKey<const KEY_LEN: usize>
where
    AESAlgorithm<KEY_LEN>: AESKeyLen<KEY_LEN>,
{
    cipher: ModeKey<KEY_LEN>,
    iv: [u8; BLOCK_LEN],
}

enum ModeEnc<'k, const N: usize>
where
    AESAlgorithm<N>: AESKeyLen<N>,
{
    Cbc(Enc<'k, CbcKey<N>, N, BLOCK_LEN>),
    Cfb(Enc<'k, CfbKey<N>, N, 0>),
    Cfb8(Enc<'k, Cfb8Key<N>, N, 0>),
}

/// The encrypting worker of an [`AESEncryptStreamKey`].
pub struct AESEncryptStream<'k, const KEY_LEN: usize>(ModeEnc<'k, KEY_LEN>)
where
    AESAlgorithm<KEY_LEN>: AESKeyLen<KEY_LEN>;

impl<const KEY_LEN: usize> EncryptStreamKey for AESEncryptStreamKey<KEY_LEN>
where
    AESAlgorithm<KEY_LEN>: AESKeyLen<KEY_LEN>,
{
    type Stream<'k> = AESEncryptStream<'k, KEY_LEN>;

    fn encrypt_stream(&self) -> Self::Stream<'_> {
        AESEncryptStream(match &self.cipher {
            ModeKey::Cbc(key) => ModeEnc::Cbc(key.create_encryptor_iv(&self.iv)),
            ModeKey::Cfb(key) => ModeEnc::Cfb(key.create_encryptor_iv(&self.iv)),
            ModeKey::Cfb8(key) => ModeEnc::Cfb8(key.create_encryptor_iv(&self.iv)),
        })
    }
}

impl<const KEY_LEN: usize> EncryptStream for AESEncryptStream<'_, KEY_LEN>
where
    AESAlgorithm<KEY_LEN>: AESKeyLen<KEY_LEN>,
{
    fn update_out_len(&self, len: usize) -> usize {
        match &self.0 {
            ModeEnc::Cbc(stream) => stream.do_encrypt_out_len(len),
            ModeEnc::Cfb(stream) => stream.do_encrypt_out_len(len),
            ModeEnc::Cfb8(stream) => stream.do_encrypt_out_len(len),
        }
    }

    fn update_out(&mut self, plaintext: &[u8], out: &mut [u8]) -> Result<usize, PKIXError> {
        match &mut self.0 {
            ModeEnc::Cbc(stream) => encrypt_update(stream, plaintext, out),
            ModeEnc::Cfb(stream) => encrypt_update(stream, plaintext, out),
            ModeEnc::Cfb8(stream) => encrypt_update(stream, plaintext, out),
        }
    }

    fn finish_out(self, out: &mut [u8]) -> Result<usize, PKIXError> {
        match self.0 {
            ModeEnc::Cbc(stream) => encrypt_finish(stream, out),
            ModeEnc::Cfb(stream) => encrypt_finish(stream, out),
            ModeEnc::Cfb8(stream) => encrypt_finish(stream, out),
        }
    }
}

enum ModeDec<'k, const N: usize>
where
    AESAlgorithm<N>: AESKeyLen<N>,
{
    Cbc(Dec<'k, CbcKey<N>, N, BLOCK_LEN>),
    Cfb(Dec<'k, CfbKey<N>, N, 0>),
    Cfb8(Dec<'k, Cfb8Key<N>, N, 0>),
}

impl<const N: usize> ModeDec<'_, N>
where
    AESAlgorithm<N>: AESKeyLen<N>,
{
    fn update_out_len(&self, len: usize) -> usize {
        match self {
            ModeDec::Cbc(stream) => stream.do_decrypt_out_len(len),
            ModeDec::Cfb(stream) => stream.do_decrypt_out_len(len),
            ModeDec::Cfb8(stream) => stream.do_decrypt_out_len(len),
        }
    }

    fn update_out(&mut self, ciphertext: &[u8], out: &mut [u8]) -> Result<usize, PKIXError> {
        match self {
            ModeDec::Cbc(stream) => decrypt_update(stream, ciphertext, out),
            ModeDec::Cfb(stream) => decrypt_update(stream, ciphertext, out),
            ModeDec::Cfb8(stream) => decrypt_update(stream, ciphertext, out),
        }
    }

    fn finish_out(self, out: &mut [u8]) -> Result<usize, PKIXError> {
        match self {
            ModeDec::Cbc(stream) => decrypt_finish(stream, out),
            ModeDec::Cfb(stream) => decrypt_finish(stream, out),
            ModeDec::Cfb8(stream) => decrypt_finish(stream, out),
        }
    }
}

enum LenKey {
    K16(ModeKey<16>),
    K24(ModeKey<24>),
    K32(ModeKey<32>),
}

enum LenDec<'k> {
    K16(ModeDec<'k, 16>),
    K24(ModeDec<'k, 24>),
    K32(ModeDec<'k, 32>),
}

/// The streaming cipher of an [`AESInputDecryptor`].
pub struct AESDecryptStreamKey {
    cipher: LenKey,
    iv: [u8; BLOCK_LEN],
}

/// The decrypting worker of an [`AESDecryptStreamKey`].
pub struct AESDecryptStream<'k>(LenDec<'k>);

impl DecryptStreamKey for AESDecryptStreamKey {
    type Stream<'k> = AESDecryptStream<'k>;

    fn decrypt_stream(&self) -> Self::Stream<'_> {
        AESDecryptStream(match &self.cipher {
            LenKey::K16(key) => LenDec::K16(key.decrypt_stream(&self.iv)),
            LenKey::K24(key) => LenDec::K24(key.decrypt_stream(&self.iv)),
            LenKey::K32(key) => LenDec::K32(key.decrypt_stream(&self.iv)),
        })
    }
}

impl DecryptStream for AESDecryptStream<'_> {
    fn update_out_len(&self, len: usize) -> usize {
        match &self.0 {
            LenDec::K16(stream) => stream.update_out_len(len),
            LenDec::K24(stream) => stream.update_out_len(len),
            LenDec::K32(stream) => stream.update_out_len(len),
        }
    }

    fn update_out(&mut self, ciphertext: &[u8], out: &mut [u8]) -> Result<usize, PKIXError> {
        match &mut self.0 {
            LenDec::K16(stream) => stream.update_out(ciphertext, out),
            LenDec::K24(stream) => stream.update_out(ciphertext, out),
            LenDec::K32(stream) => stream.update_out(ciphertext, out),
        }
    }

    fn finish_out(self, out: &mut [u8]) -> Result<usize, PKIXError> {
        match self.0 {
            LenDec::K16(stream) => stream.finish_out(out),
            LenDec::K24(stream) => stream.finish_out(out),
            LenDec::K32(stream) => stream.finish_out(out),
        }
    }
}

/// The streaming cipher of an [`AES_GCMOutputEncryptor`].
#[allow(non_camel_case_types)]
pub struct AES_GCMEncryptStreamKey<const KEY_LEN: usize>
where
    AESAlgorithm<KEY_LEN>: AESKeyLen<KEY_LEN>,
{
    key: GcmKey<KEY_LEN, GCM_TAG_LEN>,
    nonce: [u8; GCM_NONCE_LEN],
}

/// The encrypting worker of an [`AES_GCMEncryptStreamKey`].
#[allow(non_camel_case_types)]
pub struct AES_GCMEncryptStream<'k, const KEY_LEN: usize>(GcmEnc<'k, KEY_LEN, GCM_TAG_LEN>)
where
    AESAlgorithm<KEY_LEN>: AESKeyLen<KEY_LEN>;

impl<const KEY_LEN: usize> AEADEncryptStreamKey for AES_GCMEncryptStreamKey<KEY_LEN>
where
    AESAlgorithm<KEY_LEN>: AESKeyLen<KEY_LEN>,
{
    type Stream<'k> = AES_GCMEncryptStream<'k, KEY_LEN>;

    fn encrypt_stream(&self) -> Self::Stream<'_> {
        AES_GCMEncryptStream(self.key.create_encryptor_nonce(&self.nonce))
    }
}

impl<const KEY_LEN: usize> AEADEncryptStream for AES_GCMEncryptStream<'_, KEY_LEN>
where
    AESAlgorithm<KEY_LEN>: AESKeyLen<KEY_LEN>,
{
    fn update_aad(&mut self, aad: &[u8]) -> Result<(), PKIXError> {
        Ok(self.0.do_update_aad(aad)?)
    }

    fn update_out_len(&self, len: usize) -> usize {
        self.0.do_encrypt_out_len(len)
    }

    fn update_out(&mut self, plaintext: &[u8], out: &mut [u8]) -> Result<usize, PKIXError> {
        encrypt_update(&mut self.0, plaintext, out)
    }

    fn finish_out(self, out: &mut [u8], mac: &mut [u8]) -> Result<(usize, usize), PKIXError> {
        let mac = front(mac, GCM_TAG_LEN)?;
        let mut last = [0u8; GCM_TAG_LEN];
        let (len, tag) = self.0.do_encrypt_final_detached_out(&mut last)?;
        front(out, len)?.copy_from_slice(last.get(..len).unwrap_or(&[]));
        mac.copy_from_slice(&tag);
        Ok((len, GCM_TAG_LEN))
    }
}

/// One tag length under a key of any of the three lengths.
enum GcmLenKey<const T: usize> {
    K16(GcmKey<16, T>),
    K24(GcmKey<24, T>),
    K32(GcmKey<32, T>),
}

enum GcmLenDec<'k, const T: usize> {
    K16(GcmDec<'k, 16, T>),
    K24(GcmDec<'k, 24, T>),
    K32(GcmDec<'k, 32, T>),
}

fn gcm_finish<P, const T: usize>(
    stream: GCMWorker<'_, P, Decrypting, T>,
    aad: &[u8],
    mac: &[u8],
    out: &mut [u8],
) -> Result<usize, PKIXError>
where
    P: BlockPermutation<16> + ModeNames,
{
    out.fill(0);
    let mac: &[u8; T] = mac.try_into().map_err(|_| tag_failed())?;
    let mut last = [0u8; T];
    let len = stream.do_decrypt_final_detached_late_aad_out(aad, mac, &mut last)?;
    let copied = front(out, len).map(|out| out.copy_from_slice(last.get(..len).unwrap_or(&[])));
    last.fill(0);
    copied.map(|()| len)
}

impl<const T: usize> GcmLenKey<T> {
    fn decrypt_stream(&self, nonce: &[u8; GCM_NONCE_LEN]) -> GcmLenDec<'_, T> {
        match self {
            GcmLenKey::K16(key) => GcmLenDec::K16(key.create_decryptor(nonce)),
            GcmLenKey::K24(key) => GcmLenDec::K24(key.create_decryptor(nonce)),
            GcmLenKey::K32(key) => GcmLenDec::K32(key.create_decryptor(nonce)),
        }
    }
}

impl<const T: usize> GcmLenDec<'_, T> {
    fn update_out_len(&self, len: usize) -> usize {
        match self {
            GcmLenDec::K16(stream) => stream.do_decrypt_out_len(len),
            GcmLenDec::K24(stream) => stream.do_decrypt_out_len(len),
            GcmLenDec::K32(stream) => stream.do_decrypt_out_len(len),
        }
    }

    fn update_out(&mut self, ciphertext: &[u8], out: &mut [u8]) -> Result<usize, PKIXError> {
        match self {
            GcmLenDec::K16(stream) => decrypt_update(stream, ciphertext, out),
            GcmLenDec::K24(stream) => decrypt_update(stream, ciphertext, out),
            GcmLenDec::K32(stream) => decrypt_update(stream, ciphertext, out),
        }
    }

    fn finish_out(self, aad: &[u8], mac: &[u8], out: &mut [u8]) -> Result<usize, PKIXError> {
        match self {
            GcmLenDec::K16(stream) => gcm_finish(stream, aad, mac, out),
            GcmLenDec::K24(stream) => gcm_finish(stream, aad, mac, out),
            GcmLenDec::K32(stream) => gcm_finish(stream, aad, mac, out),
        }
    }
}

enum GcmTagKey {
    T12(GcmLenKey<12>),
    T13(GcmLenKey<13>),
    T14(GcmLenKey<14>),
    T15(GcmLenKey<15>),
    T16(GcmLenKey<16>),
}

enum GcmTagDec<'k> {
    T12(GcmLenDec<'k, 12>),
    T13(GcmLenDec<'k, 13>),
    T14(GcmLenDec<'k, 14>),
    T15(GcmLenDec<'k, 15>),
    T16(GcmLenDec<'k, 16>),
}

/// The streaming cipher of an [`AES_GCMInputDecryptor`].
#[allow(non_camel_case_types)]
pub struct AES_GCMDecryptStreamKey {
    key: GcmTagKey,
    nonce: [u8; GCM_NONCE_LEN],
}

/// The decrypting worker of an [`AES_GCMDecryptStreamKey`]. It holds back the last octets
/// it has seen, as many as the tag is long, until the finish.
#[allow(non_camel_case_types)]
pub struct AES_GCMDecryptStream<'k>(GcmTagDec<'k>);

impl AEADDecryptStreamKey for AES_GCMDecryptStreamKey {
    type Stream<'k> = AES_GCMDecryptStream<'k>;

    fn decrypt_stream(&self) -> Self::Stream<'_> {
        AES_GCMDecryptStream(match &self.key {
            GcmTagKey::T12(key) => GcmTagDec::T12(key.decrypt_stream(&self.nonce)),
            GcmTagKey::T13(key) => GcmTagDec::T13(key.decrypt_stream(&self.nonce)),
            GcmTagKey::T14(key) => GcmTagDec::T14(key.decrypt_stream(&self.nonce)),
            GcmTagKey::T15(key) => GcmTagDec::T15(key.decrypt_stream(&self.nonce)),
            GcmTagKey::T16(key) => GcmTagDec::T16(key.decrypt_stream(&self.nonce)),
        })
    }
}

impl AEADDecryptStream for AES_GCMDecryptStream<'_> {
    fn update_out_len(&self, len: usize) -> usize {
        match &self.0 {
            GcmTagDec::T12(stream) => stream.update_out_len(len),
            GcmTagDec::T13(stream) => stream.update_out_len(len),
            GcmTagDec::T14(stream) => stream.update_out_len(len),
            GcmTagDec::T15(stream) => stream.update_out_len(len),
            GcmTagDec::T16(stream) => stream.update_out_len(len),
        }
    }

    fn update_out(&mut self, ciphertext: &[u8], out: &mut [u8]) -> Result<usize, PKIXError> {
        match &mut self.0 {
            GcmTagDec::T12(stream) => stream.update_out(ciphertext, out),
            GcmTagDec::T13(stream) => stream.update_out(ciphertext, out),
            GcmTagDec::T14(stream) => stream.update_out(ciphertext, out),
            GcmTagDec::T15(stream) => stream.update_out(ciphertext, out),
            GcmTagDec::T16(stream) => stream.update_out(ciphertext, out),
        }
    }

    fn finish_out(self, aad: &[u8], mac: &[u8], out: &mut [u8]) -> Result<usize, PKIXError> {
        match self.0 {
            GcmTagDec::T12(stream) => stream.finish_out(aad, mac, out),
            GcmTagDec::T13(stream) => stream.finish_out(aad, mac, out),
            GcmTagDec::T14(stream) => stream.finish_out(aad, mac, out),
            GcmTagDec::T15(stream) => stream.finish_out(aad, mac, out),
            GcmTagDec::T16(stream) => stream.finish_out(aad, mac, out),
        }
    }
}
