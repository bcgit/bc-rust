//! The `PrivateKeyInfo` forms of the workspace's private keys: ML-DSA keys (feature `mldsa`,
//! RFC 9881 Section 6) and ML-KEM keys (feature `mlkem`, RFC 9935 Section 6).

use crate::PkixError;
use crate::pkcs::PrivateKeyInfo;

/// A private key type that can be read out of a `PrivateKeyInfo` and written as one: the
/// counterpart of [`SubjectPublicKey`](crate::x509::algorithms::SubjectPublicKey).
/// [`PrivateKeyInfo::key`] is the reading call.
///
/// Implemented for the ML-DSA keys (feature `mldsa`) and the ML-KEM keys (feature `mlkem`).
/// Both are read from any of the three forms their RFCs give, `seed`, `expandedKey` and
/// `both`, and written as the seed where the key holds one, "the seed format is
/// RECOMMENDED", and as the expanded key where it does not.
pub trait Pkcs8PrivateKey: Sized {
    /// A length of `scratch` that serves [`to_private_key_info`](Self::to_private_key_info)
    /// for every key of the type.
    const PRIVATE_KEY_INFO_SCRATCH_LEN: usize;

    /// The key in `info`.
    ///
    /// A `both` form is put to the seed consistency check: "If the check is done and the
    /// seed and the expandedKey are not consistent, the recipient MUST reject the private
    /// key as malformed". A public key in `info` must be the key's. An `expandedKey` alone
    /// is checked as far as the key type's own decoding checks it, so one whose parts are
    /// not of one key pair may not be detected. A seed that is all zero is refused.
    ///
    /// # Errors
    /// [`PkixError::AlgorithmMismatch`] if the algorithm or its parameters are not this key
    /// type's, [`PkixError::Asn1`] if the private key is not one of the forms, and a
    /// decoding error of the key's kind ([`PkixError::Signature`], [`PkixError::Kem`]) if
    /// its octets are not a valid key, the seed and the expanded key are not one key, or
    /// the public key is another's.
    fn from_private_key_info(info: &PrivateKeyInfo<'_>) -> Result<Self, PkixError>;

    /// The key as a `v1` `PrivateKeyInfo`, its encoding written into `scratch` and borrowed
    /// from it.
    ///
    /// # 🚨 Security Considerations 🚨
    /// `scratch` is zeroized first, on every path, and then holds the private key. Clearing
    /// it is the caller's: a
    /// `Secret<[u8; N]>` of `bouncycastle-utils` or a `SecretVec` of `bouncycastle-core`
    /// does so when dropped.
    ///
    /// # Errors
    /// [`PkixError::Asn1`] with
    /// [`ErrorKind::InsufficientSize`](crate::asn1::ErrorKind::InsufficientSize) if `scratch`
    /// is shorter than the key's encoding, and [`PkixError::InvalidForCreation`] for a key
    /// that was never filled (`zeroized()`, or a generation into it that failed).
    fn to_private_key_info<'s>(
        &self,
        scratch: &'s mut [u8],
    ) -> Result<PrivateKeyInfo<'s>, PkixError>;
}

#[cfg(any(feature = "mldsa", feature = "mlkem"))]
mod seeded {
    use bouncycastle_core::errors::{KeyDecodingError, KeyMaterialError};
    use bouncycastle_core::key_material::{KeyMaterial, KeyType};
    use bouncycastle_core::traits::{KeyPairFromSeed, PrivateKey, PublicKey};
    use bouncycastle_utils::ct::{ct_eq_bytes, ct_eq_zero_bytes};
    use bouncycastle_utils::secret::Secret;

    use crate::PkixError;
    use crate::asn1::{Asn1, Config, Error, ErrorKind, OctetString, Oid, SliceReader};
    use crate::pkcs::PrivateKeyInfo;
    use crate::x509::AlgorithmIdentifier;

    /// The private key of RFC 9881 Section 6 and of RFC 9935 Section 6, which differ in
    /// the lengths alone: `CHOICE { seed [0] OCTET STRING (SIZE (n)), expandedKey OCTET
    /// STRING (SIZE (m)), both SEQUENCE { seed OCTET STRING (SIZE (n)), expandedKey OCTET
    /// STRING (SIZE (m)) } }`. No `Debug`: it is the key.
    #[derive(Asn1)]
    enum SeedOrExpanded<'a> {
        #[asn1(implicit = 0)]
        Seed(OctetString<'a>),
        ExpandedKey(OctetString<'a>),
        Both(Both<'a>),
    }

    #[derive(Asn1)]
    struct Both<'a> {
        seed: OctetString<'a>,
        expanded_key: OctetString<'a>,
    }

    /// A decoding error of `K`'s kind: a signature key's is `PkixError::Signature`, a KEM
    /// key's `PkixError::Kem`.
    fn malformed<K, const SEED_LEN: usize>(what: &'static str) -> PkixError
    where
        K: KeyPairFromSeed<SEED_LEN>,
        K::Error: From<KeyDecodingError>,
        PkixError: From<K::Error>,
    {
        K::Error::from(KeyDecodingError(what)).into()
    }

    /// The key pair of `seed`, expanded where it is returned from.
    fn from_seed<K, const SEED_LEN: usize>(seed: &[u8]) -> Result<K, PkixError>
    where
        K: KeyPairFromSeed<SEED_LEN>,
        K::Error: From<KeyDecodingError>,
        PkixError: From<K::Error>,
    {
        if seed.len() != SEED_LEN {
            return Err(malformed::<K, SEED_LEN>("the seed is not of the algorithm's length"));
        }
        // Key material that is all zero is typed as zeroized, which no key is made from.
        if ct_eq_zero_bytes(seed) {
            return Err(malformed::<K, SEED_LEN>("the seed is all zero"));
        }
        let seed = KeyMaterial::<SEED_LEN>::from_bytes_as_type(seed, KeyType::Seed)
            .map_err(<K::Error as From<KeyMaterialError>>::from)?;
        let mut key = K::zeroized();
        K::from_seed_out(&seed, &mut key)?;
        Ok(key)
    }

    /// The key of `info`, whose algorithm must be `algorithm` with no parameters, as RFC
    /// 9881 Section 2 and RFC 9935 Section 3 have them. `filled` is whether a decoded key
    /// is a key at all, which an `expandedKey` of zeros is not.
    pub(super) fn key_from_info<
        K,
        const SEED_LEN: usize,
        const SK_LEN: usize,
        const PK_LEN: usize,
    >(
        info: &PrivateKeyInfo<'_>,
        algorithm: Oid<'static>,
        filled: fn(&K) -> bool,
    ) -> Result<K, PkixError>
    where
        K: KeyPairFromSeed<SEED_LEN> + PrivateKey<SK_LEN>,
        K::PublicKey: PublicKey<PK_LEN>,
        K::Error: From<KeyDecodingError>,
        PkixError: From<K::Error>,
    {
        let malformed = malformed::<K, SEED_LEN>;
        let identifier = &info.private_key_algorithm;
        if identifier.algorithm != algorithm || identifier.parameters.is_some() {
            return Err(PkixError::AlgorithmMismatch);
        }
        let mut reader = SliceReader::new(info.private_key.as_bytes(), &Config::DER);
        let form = reader.read::<SeedOrExpanded<'_>>()?;
        reader.finish()?;
        let key: K = match form {
            SeedOrExpanded::Seed(seed) => from_seed(seed.as_bytes())?,
            SeedOrExpanded::ExpandedKey(expanded) => {
                let key = K::from_bytes(expanded.as_bytes()).map_err(K::Error::from)?;
                if !filled(&key) {
                    return Err(malformed("the expanded key is not a key"));
                }
                key
            }
            SeedOrExpanded::Both(both) => {
                // "The seed consistency check consists of regenerating the expanded form
                // from the seed ... and ensuring it is bytewise equal to the value
                // presented in the private key."
                let key: K = from_seed(both.seed.as_bytes())?;
                let mut expanded = Secret::<[u8; SK_LEN]>::new();
                key.encode_out(&mut expanded);
                if !ct_eq_bytes(&expanded[..], both.expanded_key.as_bytes()) {
                    return Err(malformed("the seed and the expanded key are not consistent"));
                }
                key
            }
        };
        if let Some(public_key) = &info.public_key {
            let own = key.pub_key()?.encode();
            if public_key.unused_bits() != 0 || public_key.data() != own {
                return Err(malformed("the public key is not the private key's"));
            }
        }
        Ok(key)
    }

    /// The length of the `expandedKey` form of a key of `SK_LEN` octets: the OCTET STRING's
    /// header is four octets for the lengths these keys have.
    ///
    /// # Panics
    /// For any other length, so it is only ever evaluated at compile time.
    pub(super) const fn expanded_len(sk_len: usize) -> usize {
        assert!(sk_len > 0xFF && sk_len <= 0xFFFF);
        sk_len + 4
    }

    /// `key` as the `seed` form if `seed` is given, and as the `expandedKey` form if not;
    /// `filled` is whether it is a key at all.
    pub(super) fn key_to_info<'s, K, const SK_LEN: usize>(
        key: &K,
        filled: bool,
        seed: Option<&[u8]>,
        algorithm: Oid<'static>,
        scratch: &'s mut [u8],
    ) -> Result<PrivateKeyInfo<'s>, PkixError>
    where
        K: PrivateKey<SK_LEN>,
    {
        scratch.fill(0);
        if !filled {
            return Err(PkixError::InvalidForCreation("a key that was never filled"));
        }
        let too_small = |required| Error::new(ErrorKind::InsufficientSize { required }, 0);
        let private_key: &[u8] = match seed {
            Some(seed) => {
                // seed [0] OCTET STRING, with the one length octet of a seed shorter than
                // 128 octets.
                let seed_len = u8::try_from(seed.len()).ok().filter(|len| *len < 0x80);
                let seed_len =
                    seed_len.ok_or(PkixError::InvalidForCreation("the seed's length"))?;
                let len = seed.len().saturating_add(2);
                let out = scratch.get_mut(..len).ok_or_else(|| too_small(len))?;
                let (header, body) = out.split_at_mut(2);
                header.copy_from_slice(&[0x80, seed_len]);
                body.copy_from_slice(seed);
                out
            }
            None => {
                let len = const { expanded_len(SK_LEN) };
                let out = scratch.get_mut(..len).ok_or_else(|| too_small(len))?;
                let (header, body) = out.split_at_mut(4);
                header.copy_from_slice(&[0x04, 0x82, (SK_LEN >> 8) as u8, SK_LEN as u8]);
                let body: &mut [u8; SK_LEN] = body.try_into().map_err(|_| too_small(len))?;
                key.encode_out(body);
                out
            }
        };
        Ok(PrivateKeyInfo::new(AlgorithmIdentifier::new(algorithm), private_key))
    }
}

#[cfg(feature = "mldsa")]
mod mldsa {
    use bouncycastle_core::key_material::KeyMaterialTrait;
    use bouncycastle_pqc::mldsa::{
        MLDSA44_PK_LEN, MLDSA44_SK_LEN, MLDSA44PrivateKey, MLDSA65_PK_LEN, MLDSA65_SK_LEN,
        MLDSA65PrivateKey, MLDSA87_PK_LEN, MLDSA87_SK_LEN, MLDSA87PrivateKey, MLDSAPrivateKeyTrait,
    };

    use crate::PkixError;
    use crate::pkcs::PrivateKeyInfo;
    use crate::pkcs::algorithms::Pkcs8PrivateKey;
    use crate::pkcs::algorithms::seeded::{expanded_len, key_from_info, key_to_info};
    use crate::x509::oid;

    impl Pkcs8PrivateKey for MLDSA44PrivateKey {
        const PRIVATE_KEY_INFO_SCRATCH_LEN: usize = expanded_len(MLDSA44_SK_LEN);

        fn from_private_key_info(info: &PrivateKeyInfo<'_>) -> Result<Self, PkixError> {
            key_from_info::<_, 32, MLDSA44_SK_LEN, MLDSA44_PK_LEN>(info, oid::ID_ML_DSA_44, |key| {
                key.tr() != &[0; 64]
            })
        }

        fn to_private_key_info<'s>(
            &self,
            scratch: &'s mut [u8],
        ) -> Result<PrivateKeyInfo<'s>, PkixError> {
            let seed = self.seed().map(KeyMaterialTrait::ref_to_bytes);
            key_to_info::<_, MLDSA44_SK_LEN>(
                self,
                self.tr() != &[0; 64],
                seed,
                oid::ID_ML_DSA_44,
                scratch,
            )
        }
    }

    impl Pkcs8PrivateKey for MLDSA65PrivateKey {
        const PRIVATE_KEY_INFO_SCRATCH_LEN: usize = expanded_len(MLDSA65_SK_LEN);

        fn from_private_key_info(info: &PrivateKeyInfo<'_>) -> Result<Self, PkixError> {
            key_from_info::<_, 32, MLDSA65_SK_LEN, MLDSA65_PK_LEN>(info, oid::ID_ML_DSA_65, |key| {
                key.tr() != &[0; 64]
            })
        }

        fn to_private_key_info<'s>(
            &self,
            scratch: &'s mut [u8],
        ) -> Result<PrivateKeyInfo<'s>, PkixError> {
            let seed = self.seed().map(KeyMaterialTrait::ref_to_bytes);
            key_to_info::<_, MLDSA65_SK_LEN>(
                self,
                self.tr() != &[0; 64],
                seed,
                oid::ID_ML_DSA_65,
                scratch,
            )
        }
    }

    impl Pkcs8PrivateKey for MLDSA87PrivateKey {
        const PRIVATE_KEY_INFO_SCRATCH_LEN: usize = expanded_len(MLDSA87_SK_LEN);

        fn from_private_key_info(info: &PrivateKeyInfo<'_>) -> Result<Self, PkixError> {
            key_from_info::<_, 32, MLDSA87_SK_LEN, MLDSA87_PK_LEN>(info, oid::ID_ML_DSA_87, |key| {
                key.tr() != &[0; 64]
            })
        }

        fn to_private_key_info<'s>(
            &self,
            scratch: &'s mut [u8],
        ) -> Result<PrivateKeyInfo<'s>, PkixError> {
            let seed = self.seed().map(KeyMaterialTrait::ref_to_bytes);
            key_to_info::<_, MLDSA87_SK_LEN>(
                self,
                self.tr() != &[0; 64],
                seed,
                oid::ID_ML_DSA_87,
                scratch,
            )
        }
    }
}

#[cfg(feature = "mlkem")]
mod mlkem {
    use bouncycastle_core::key_material::KeyMaterialTrait;
    use bouncycastle_pqc::mlkem::{
        MLKEM512_PK_LEN, MLKEM512_SK_LEN, MLKEM512PrivateKey, MLKEM768_PK_LEN, MLKEM768_SK_LEN,
        MLKEM768PrivateKey, MLKEM1024_PK_LEN, MLKEM1024_SK_LEN, MLKEM1024PrivateKey,
        MLKEMPrivateKeyTrait,
    };

    use crate::PkixError;
    use crate::pkcs::PrivateKeyInfo;
    use crate::pkcs::algorithms::Pkcs8PrivateKey;
    use crate::pkcs::algorithms::seeded::{expanded_len, key_from_info, key_to_info};
    use crate::x509::oid;

    impl Pkcs8PrivateKey for MLKEM512PrivateKey {
        const PRIVATE_KEY_INFO_SCRATCH_LEN: usize = expanded_len(MLKEM512_SK_LEN);

        fn from_private_key_info(info: &PrivateKeyInfo<'_>) -> Result<Self, PkixError> {
            key_from_info::<_, 64, MLKEM512_SK_LEN, MLKEM512_PK_LEN>(
                info,
                oid::ID_ALG_ML_KEM_512,
                |key| key.pk().is_ok(),
            )
        }

        fn to_private_key_info<'s>(
            &self,
            scratch: &'s mut [u8],
        ) -> Result<PrivateKeyInfo<'s>, PkixError> {
            let seed = self.seed();
            let seed = seed.as_ref().map(KeyMaterialTrait::ref_to_bytes);
            key_to_info::<_, MLKEM512_SK_LEN>(
                self,
                self.pk().is_ok(),
                seed,
                oid::ID_ALG_ML_KEM_512,
                scratch,
            )
        }
    }

    impl Pkcs8PrivateKey for MLKEM768PrivateKey {
        const PRIVATE_KEY_INFO_SCRATCH_LEN: usize = expanded_len(MLKEM768_SK_LEN);

        fn from_private_key_info(info: &PrivateKeyInfo<'_>) -> Result<Self, PkixError> {
            key_from_info::<_, 64, MLKEM768_SK_LEN, MLKEM768_PK_LEN>(
                info,
                oid::ID_ALG_ML_KEM_768,
                |key| key.pk().is_ok(),
            )
        }

        fn to_private_key_info<'s>(
            &self,
            scratch: &'s mut [u8],
        ) -> Result<PrivateKeyInfo<'s>, PkixError> {
            let seed = self.seed();
            let seed = seed.as_ref().map(KeyMaterialTrait::ref_to_bytes);
            key_to_info::<_, MLKEM768_SK_LEN>(
                self,
                self.pk().is_ok(),
                seed,
                oid::ID_ALG_ML_KEM_768,
                scratch,
            )
        }
    }

    impl Pkcs8PrivateKey for MLKEM1024PrivateKey {
        const PRIVATE_KEY_INFO_SCRATCH_LEN: usize = expanded_len(MLKEM1024_SK_LEN);

        fn from_private_key_info(info: &PrivateKeyInfo<'_>) -> Result<Self, PkixError> {
            key_from_info::<_, 64, MLKEM1024_SK_LEN, MLKEM1024_PK_LEN>(
                info,
                oid::ID_ALG_ML_KEM_1024,
                |key| key.pk().is_ok(),
            )
        }

        fn to_private_key_info<'s>(
            &self,
            scratch: &'s mut [u8],
        ) -> Result<PrivateKeyInfo<'s>, PkixError> {
            let seed = self.seed();
            let seed = seed.as_ref().map(KeyMaterialTrait::ref_to_bytes);
            key_to_info::<_, MLKEM1024_SK_LEN>(
                self,
                self.pk().is_ok(),
                seed,
                oid::ID_ALG_ML_KEM_1024,
                scratch,
            )
        }
    }
}
