//! The `PrivateKeyInfo` forms of the workspace's private keys: ML-DSA keys (feature `mldsa`,
//! RFC 9881 Section 6), ML-KEM keys (feature `mlkem`, RFC 9935 Section 6), EC keys for ECDSA
//! and ECDH (feature `ecdsa`, RFC 5915), X25519 and X448 keys (feature `ecdh`) and Ed25519
//! and Ed448 keys (feature `eddsa`, both RFC 8410 Section 7), SLH-DSA keys (feature `slhdsa`,
//! RFC 9909 Section 7), and RSA keys (feature `rsa`, RFC 8017 Appendix A.1.2).

use crate::PKIXError;
use crate::pkcs::PrivateKeyInfo;

/// A private key type that can be read out of a `PrivateKeyInfo`: the counterpart of
/// [`SubjectPublicKey`](crate::x509::algorithms::SubjectPublicKey).
/// [`PrivateKeyInfo::key`] is the reading call, and [`ExportablePrivateKey`] the writing
/// half, for the key types that have one.
///
/// Implemented for the ML-DSA keys (feature `mldsa`), the ML-KEM keys (feature `mlkem`),
/// `ECDSAPrivateKey<C, H>` and `ECCDHPrivateKey<C>` on a
/// [`NamedCurve`](crate::x509::algorithms::NamedCurve) (feature `ecdsa`), the X25519 and X448
/// keys (feature `ecdh`), the Ed25519 and Ed448 keys (feature `eddsa`), the SLH-DSA keys
/// (feature `slhdsa`) and `RSAPrivateKey<A>` (feature `rsa`). The first two are read from any of the three forms their RFCs give,
/// `seed`, `expandedKey` and `both`.
pub trait PKCS8PrivateKey: Sized {
    /// The key in `info`.
    ///
    /// What follows is the ML-DSA and ML-KEM keys'; an RSA key is read as
    /// `rsa_private_components_from_info` reads it. A `both` form is put to the seed consistency check: "If the check is done and the
    /// seed and the expandedKey are not consistent, the recipient MUST reject the private
    /// key as malformed". A public key in `info` must be the key's. An `expandedKey` alone
    /// is checked as far as the key type's own decoding checks it, so one whose parts are
    /// not of one key pair may not be detected. A seed that is all zero is refused.
    ///
    /// # Errors
    /// [`PKIXError::AlgorithmMismatch`] if the algorithm or its parameters are not this key
    /// type's, [`PKIXError::ASN1`] if the private key is not one of the forms, and a
    /// decoding error of the key's kind ([`PKIXError::Signature`], [`PKIXError::KEM`]) if
    /// its octets are not a valid key, the seed and the expanded key are not one key, or
    /// the public key is another's.
    fn from_private_key_info(info: &PrivateKeyInfo<'_>) -> Result<Self, PKIXError>;
}

/// A private key type that can also be written as a `PrivateKeyInfo`: one that holds its
/// key material and what the form needs of it. A key held in a device is not one.
///
/// An EC key is written with its curve and its public key. An ML-DSA or ML-KEM key is
/// written in the form it prefers (`preferred_format` on the key), which is `both`, the
/// seed and the expanded key, unless the key was told otherwise, and the expanded key for
/// a key that holds no seed. RFC 9881 and RFC 9935 recommend the seed alone, "as it is the
/// most compact representation", and there are readers that take only an expanded key;
/// `with_preferred_format` gives a key that prefers either. An RSA key is written as a
/// two-prime `RSAPrivateKey` under `rsaEncryption`, with the private exponent it computes
/// for the purpose.
pub trait ExportablePrivateKey: PKCS8PrivateKey {
    /// A length of `scratch` that serves [`to_private_key_info`](Self::to_private_key_info)
    /// for every key of the type.
    const PRIVATE_KEY_INFO_SCRATCH_LEN: usize;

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
    /// [`PKIXError::ASN1`] with
    /// [`ErrorKind::InsufficientSize`](crate::asn1::ErrorKind::InsufficientSize) if `scratch`
    /// is shorter than the key's encoding, and [`PKIXError::InvalidForCreation`] for a key
    /// that was never filled (`zeroized()`, or a generation into it that failed).
    fn to_private_key_info<'s>(
        &self,
        scratch: &'s mut [u8],
    ) -> Result<PrivateKeyInfo<'s>, PKIXError>;
}

#[cfg(any(feature = "mldsa", feature = "mlkem"))]
mod seeded {
    use bouncycastle_core::errors::{KeyDecodingError, KeyMaterialError};
    use bouncycastle_core::key_material::{KeyMaterial, KeyType};
    use bouncycastle_core::traits::{KeyPairFromSeed, PrivateKey, PublicKey};
    use bouncycastle_utils::ct::{ct_eq_bytes, ct_eq_zero_bytes};
    use bouncycastle_utils::secret::Secret;

    use bouncycastle_pqc::PreferredKeyFormat;

    use crate::PKIXError;
    use crate::asn1::{Asn1, Config, Error, ErrorKind, OID, OctetString, SliceReader};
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

    /// A decoding error of `K`'s kind: a signature key's is `PKIXError::Signature`, a KEM
    /// key's `PKIXError::KEM`.
    fn malformed<K, const SEED_LEN: usize>(what: &'static str) -> PKIXError
    where
        K: KeyPairFromSeed<SEED_LEN>,
        K::Error: From<KeyDecodingError>,
        PKIXError: From<K::Error>,
    {
        K::Error::from(KeyDecodingError(what)).into()
    }

    /// The key pair of `seed`, expanded where it is returned from.
    fn from_seed<K, const SEED_LEN: usize>(seed: &[u8]) -> Result<K, PKIXError>
    where
        K: KeyPairFromSeed<SEED_LEN>,
        K::Error: From<KeyDecodingError>,
        PKIXError: From<K::Error>,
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
        algorithm: OID<'static>,
        filled: fn(&K) -> bool,
    ) -> Result<K, PKIXError>
    where
        K: KeyPairFromSeed<SEED_LEN> + PrivateKey<SK_LEN>,
        K::PublicKey: PublicKey<PK_LEN>,
        K::Error: From<KeyDecodingError>,
        PKIXError: From<K::Error>,
    {
        let malformed = malformed::<K, SEED_LEN>;
        let identifier = &info.private_key_algorithm;
        if identifier.algorithm != algorithm || identifier.parameters.is_some() {
            return Err(PKIXError::AlgorithmMismatch);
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

    /// The length of the `both` form of a key of `SK_LEN` octets with a seed of `seed_len`:
    /// the SEQUENCE's header and the expanded key's are four octets and the seed's two, for
    /// the lengths these keys have.
    ///
    /// # Panics
    /// For any other length, so it is only ever evaluated at compile time.
    pub(super) const fn both_len(seed_len: usize, sk_len: usize) -> usize {
        assert!(seed_len < 0x80 && 2 + seed_len + expanded_len(sk_len) <= 0xFFFF);
        4 + 2 + seed_len + expanded_len(sk_len)
    }

    /// `key` in `form`, the form it prefers, or as its expanded key if it holds no `seed`;
    /// `filled` is whether it is a key at all.
    pub(super) fn key_to_info<'s, K, const SK_LEN: usize>(
        key: &K,
        filled: bool,
        seed: Option<&[u8]>,
        form: PreferredKeyFormat,
        algorithm: OID<'static>,
        scratch: &'s mut [u8],
    ) -> Result<PrivateKeyInfo<'s>, PKIXError>
    where
        K: PrivateKey<SK_LEN>,
    {
        scratch.fill(0);
        if !filled {
            return Err(PKIXError::InvalidForCreation("a key that was never filled"));
        }
        let too_small = |required| Error::new(ErrorKind::InsufficientSize { required }, 0);
        let private_key: &[u8] = match (form, seed) {
            (PreferredKeyFormat::SeedOnly, Some(seed)) => {
                // seed [0] OCTET STRING, with the one length octet of a seed shorter than
                // 128 octets.
                let seed_len = u8::try_from(seed.len()).ok().filter(|len| *len < 0x80);
                let seed_len =
                    seed_len.ok_or(PKIXError::InvalidForCreation("the seed's length"))?;
                let len = seed.len().saturating_add(2);
                let out = scratch.get_mut(..len).ok_or_else(|| too_small(len))?;
                let (header, body) = out.split_at_mut(2);
                header.copy_from_slice(&[0x80, seed_len]);
                body.copy_from_slice(seed);
                out
            }
            (PreferredKeyFormat::Both, Some(seed)) => {
                // both SEQUENCE { seed OCTET STRING, expandedKey OCTET STRING }, with the
                // one length octet of a seed shorter than 128 octets and the two of a
                // content of 256 octets or more.
                let seed_len = u8::try_from(seed.len()).ok().filter(|len| *len < 0x80);
                let seed_len =
                    seed_len.ok_or(PKIXError::InvalidForCreation("the seed's length"))?;
                let expanded = const { expanded_len(SK_LEN) };
                let content = seed.len().saturating_add(2).saturating_add(expanded);
                let content_len = u16::try_from(content)
                    .map_err(|_| PKIXError::InvalidForCreation("the key's length"))?;
                let len = content.saturating_add(4);
                let out = scratch.get_mut(..len).ok_or_else(|| too_small(len))?;
                let (header, rest) = out.split_at_mut(4);
                let [high, low] = content_len.to_be_bytes();
                header.copy_from_slice(&[0x30, 0x82, high, low]);
                let (seed_out, rest) = rest.split_at_mut(seed.len().saturating_add(2));
                let (header, body) = seed_out.split_at_mut(2);
                header.copy_from_slice(&[0x04, seed_len]);
                body.copy_from_slice(seed);
                let (header, body) = rest.split_at_mut(4);
                header.copy_from_slice(&[0x04, 0x82, (SK_LEN >> 8) as u8, SK_LEN as u8]);
                let body: &mut [u8; SK_LEN] = body.try_into().map_err(|_| too_small(len))?;
                key.encode_out(body);
                out
            }
            (PreferredKeyFormat::ExpandedKey, _) | (_, None) => {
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
        MLDSA_SEED_LEN, MLDSA44_PK_LEN, MLDSA44_SK_LEN, MLDSA44PrivateKey, MLDSA65_PK_LEN,
        MLDSA65_SK_LEN, MLDSA65PrivateKey, MLDSA87_PK_LEN, MLDSA87_SK_LEN, MLDSA87PrivateKey,
        MLDSAPrivateKeyTrait,
    };

    use crate::PKIXError;
    use crate::pkcs::PrivateKeyInfo;
    use crate::pkcs::algorithms::seeded::{both_len, key_from_info, key_to_info};
    use crate::pkcs::algorithms::{ExportablePrivateKey, PKCS8PrivateKey};
    use crate::x509::oid;

    impl PKCS8PrivateKey for MLDSA44PrivateKey {
        fn from_private_key_info(info: &PrivateKeyInfo<'_>) -> Result<Self, PKIXError> {
            key_from_info::<_, 32, MLDSA44_SK_LEN, MLDSA44_PK_LEN>(info, oid::ID_ML_DSA_44, |key| {
                key.tr() != &[0; 64]
            })
        }
    }

    impl ExportablePrivateKey for MLDSA44PrivateKey {
        const PRIVATE_KEY_INFO_SCRATCH_LEN: usize = both_len(MLDSA_SEED_LEN, MLDSA44_SK_LEN);

        fn to_private_key_info<'s>(
            &self,
            scratch: &'s mut [u8],
        ) -> Result<PrivateKeyInfo<'s>, PKIXError> {
            let seed = self.seed().map(KeyMaterialTrait::ref_to_bytes);
            key_to_info::<_, MLDSA44_SK_LEN>(
                self,
                self.tr() != &[0; 64],
                seed,
                self.preferred_format(),
                oid::ID_ML_DSA_44,
                scratch,
            )
        }
    }

    impl PKCS8PrivateKey for MLDSA65PrivateKey {
        fn from_private_key_info(info: &PrivateKeyInfo<'_>) -> Result<Self, PKIXError> {
            key_from_info::<_, 32, MLDSA65_SK_LEN, MLDSA65_PK_LEN>(info, oid::ID_ML_DSA_65, |key| {
                key.tr() != &[0; 64]
            })
        }
    }

    impl ExportablePrivateKey for MLDSA65PrivateKey {
        const PRIVATE_KEY_INFO_SCRATCH_LEN: usize = both_len(MLDSA_SEED_LEN, MLDSA65_SK_LEN);

        fn to_private_key_info<'s>(
            &self,
            scratch: &'s mut [u8],
        ) -> Result<PrivateKeyInfo<'s>, PKIXError> {
            let seed = self.seed().map(KeyMaterialTrait::ref_to_bytes);
            key_to_info::<_, MLDSA65_SK_LEN>(
                self,
                self.tr() != &[0; 64],
                seed,
                self.preferred_format(),
                oid::ID_ML_DSA_65,
                scratch,
            )
        }
    }

    impl PKCS8PrivateKey for MLDSA87PrivateKey {
        fn from_private_key_info(info: &PrivateKeyInfo<'_>) -> Result<Self, PKIXError> {
            key_from_info::<_, 32, MLDSA87_SK_LEN, MLDSA87_PK_LEN>(info, oid::ID_ML_DSA_87, |key| {
                key.tr() != &[0; 64]
            })
        }
    }

    impl ExportablePrivateKey for MLDSA87PrivateKey {
        const PRIVATE_KEY_INFO_SCRATCH_LEN: usize = both_len(MLDSA_SEED_LEN, MLDSA87_SK_LEN);

        fn to_private_key_info<'s>(
            &self,
            scratch: &'s mut [u8],
        ) -> Result<PrivateKeyInfo<'s>, PKIXError> {
            let seed = self.seed().map(KeyMaterialTrait::ref_to_bytes);
            key_to_info::<_, MLDSA87_SK_LEN>(
                self,
                self.tr() != &[0; 64],
                seed,
                self.preferred_format(),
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
        MLKEM_SEED_LEN, MLKEM512_PK_LEN, MLKEM512_SK_LEN, MLKEM512PrivateKey, MLKEM768_PK_LEN,
        MLKEM768_SK_LEN, MLKEM768PrivateKey, MLKEM1024_PK_LEN, MLKEM1024_SK_LEN,
        MLKEM1024PrivateKey, MLKEMPrivateKeyTrait,
    };

    use crate::PKIXError;
    use crate::pkcs::PrivateKeyInfo;
    use crate::pkcs::algorithms::seeded::{both_len, key_from_info, key_to_info};
    use crate::pkcs::algorithms::{ExportablePrivateKey, PKCS8PrivateKey};
    use crate::x509::oid;

    impl PKCS8PrivateKey for MLKEM512PrivateKey {
        fn from_private_key_info(info: &PrivateKeyInfo<'_>) -> Result<Self, PKIXError> {
            key_from_info::<_, 64, MLKEM512_SK_LEN, MLKEM512_PK_LEN>(
                info,
                oid::ID_ALG_ML_KEM_512,
                |key| key.pk().is_ok(),
            )
        }
    }

    impl ExportablePrivateKey for MLKEM512PrivateKey {
        const PRIVATE_KEY_INFO_SCRATCH_LEN: usize = both_len(MLKEM_SEED_LEN, MLKEM512_SK_LEN);

        fn to_private_key_info<'s>(
            &self,
            scratch: &'s mut [u8],
        ) -> Result<PrivateKeyInfo<'s>, PKIXError> {
            let seed = self.seed();
            let seed = seed.as_ref().map(KeyMaterialTrait::ref_to_bytes);
            key_to_info::<_, MLKEM512_SK_LEN>(
                self,
                self.pk().is_ok(),
                seed,
                self.preferred_format(),
                oid::ID_ALG_ML_KEM_512,
                scratch,
            )
        }
    }

    impl PKCS8PrivateKey for MLKEM768PrivateKey {
        fn from_private_key_info(info: &PrivateKeyInfo<'_>) -> Result<Self, PKIXError> {
            key_from_info::<_, 64, MLKEM768_SK_LEN, MLKEM768_PK_LEN>(
                info,
                oid::ID_ALG_ML_KEM_768,
                |key| key.pk().is_ok(),
            )
        }
    }

    impl ExportablePrivateKey for MLKEM768PrivateKey {
        const PRIVATE_KEY_INFO_SCRATCH_LEN: usize = both_len(MLKEM_SEED_LEN, MLKEM768_SK_LEN);

        fn to_private_key_info<'s>(
            &self,
            scratch: &'s mut [u8],
        ) -> Result<PrivateKeyInfo<'s>, PKIXError> {
            let seed = self.seed();
            let seed = seed.as_ref().map(KeyMaterialTrait::ref_to_bytes);
            key_to_info::<_, MLKEM768_SK_LEN>(
                self,
                self.pk().is_ok(),
                seed,
                self.preferred_format(),
                oid::ID_ALG_ML_KEM_768,
                scratch,
            )
        }
    }

    impl PKCS8PrivateKey for MLKEM1024PrivateKey {
        fn from_private_key_info(info: &PrivateKeyInfo<'_>) -> Result<Self, PKIXError> {
            key_from_info::<_, 64, MLKEM1024_SK_LEN, MLKEM1024_PK_LEN>(
                info,
                oid::ID_ALG_ML_KEM_1024,
                |key| key.pk().is_ok(),
            )
        }
    }

    impl ExportablePrivateKey for MLKEM1024PrivateKey {
        const PRIVATE_KEY_INFO_SCRATCH_LEN: usize = both_len(MLKEM_SEED_LEN, MLKEM1024_SK_LEN);

        fn to_private_key_info<'s>(
            &self,
            scratch: &'s mut [u8],
        ) -> Result<PrivateKeyInfo<'s>, PKIXError> {
            let seed = self.seed();
            let seed = seed.as_ref().map(KeyMaterialTrait::ref_to_bytes);
            key_to_info::<_, MLKEM1024_SK_LEN>(
                self,
                self.pk().is_ok(),
                seed,
                self.preferred_format(),
                oid::ID_ALG_ML_KEM_1024,
                scratch,
            )
        }
    }
}

#[cfg(feature = "ecdsa")]
mod ec {
    use bouncycastle_core::errors::KeyDecodingError;
    use bouncycastle_core::traits::{PrivateKey, PublicKey};
    use bouncycastle_ec::curve::Curve;
    use bouncycastle_ec::eccdh::{ECCDHPrivateKey, ECCDHPublicKey};
    use bouncycastle_ec::ecdsa::{ECDSACurve, ECDSAHash, ECDSAPrivateKey, ECDSAPublicKey};

    use crate::PKIXError;
    use crate::asn1::{Asn1, BitString, Config, Error, ErrorKind, OID, OctetString};
    use crate::asn1::{decode_from_slice, encode_to_slice};
    use crate::pkcs::PrivateKeyInfo;
    use crate::pkcs::algorithms::{ExportablePrivateKey, PKCS8PrivateKey};
    use crate::x509::algorithms::NamedCurve;
    use crate::x509::{AlgorithmIdentifier, AlgorithmParameters, oid};

    /// `ECPrivateKey ::= SEQUENCE { version INTEGER { ecPrivkeyVer1(1) }, privateKey OCTET
    /// STRING, parameters [0] ECParameters {{ NamedCurve }} OPTIONAL, publicKey [1] BIT STRING
    /// OPTIONAL }` (RFC 5915 Section 3), in a module of explicit tags. No `Debug`: it is
    /// the key.
    #[derive(Asn1)]
    struct ECPrivateKey<'a> {
        version: u8,
        private_key: OctetString<'a>,
        #[asn1(explicit = 0)]
        parameters: Option<OID<'a>>,
        #[asn1(explicit = 1)]
        public_key: Option<BitString<'a>>,
    }

    /// The scalar of `info`, an EC key on `C`, and the public keys it carries: the
    /// `ECPrivateKey`'s and the `PrivateKeyInfo`'s own, each of which must be the key's.
    fn scalar_of<'a, C: NamedCurve>(
        info: &PrivateKeyInfo<'a>,
        malformed: fn(KeyDecodingError) -> PKIXError,
    ) -> Result<(&'a [u8], [Option<&'a [u8]>; 2]), PKIXError> {
        let algorithm = &info.private_key_algorithm;
        let on_curve = algorithm.algorithm == oid::ID_EC_PUBLIC_KEY
            && matches!(&algorithm.parameters, Some(AlgorithmParameters::OID(c)) if *c == C::OID);
        if !on_curve {
            return Err(PKIXError::AlgorithmMismatch);
        }
        // "receivers SHOULD be prepared to handle Basic Encoding Rules" (Section 4).
        let key: ECPrivateKey<'a> = decode_from_slice(info.private_key.as_bytes(), &Config::BER)?;
        if key.version != 1 {
            return Err(malformed(KeyDecodingError("the ECPrivateKey version is not 1")));
        }
        if key.parameters.as_ref().is_some_and(|curve| *curve != C::OID) {
            return Err(PKIXError::AlgorithmMismatch);
        }
        let mut public = [None; 2];
        for (slot, bits) in public.iter_mut().zip([&key.public_key, &info.public_key]) {
            if let Some(bits) = bits {
                if bits.unused_bits() != 0 {
                    return Err(malformed(KeyDecodingError("the public key has unused bits")));
                }
                *slot = Some(bits.data());
            }
        }
        Ok((key.private_key.as_bytes(), public))
    }

    /// The `PrivateKeyInfo` of an EC key on `C`: `fill` writes the scalar and the public
    /// point, uncompressed, into what it is given, and says whether there is a key. The
    /// `ECPrivateKey` has the curve and the public key: "implementations that conform to
    /// this document MUST always include the parameters field" and "SHOULD always include
    /// the publicKey field" (Section 3).
    fn info_of<'s, C: NamedCurve, const SK_LEN: usize, const PK_LEN: usize>(
        scratch: &'s mut [u8],
        fill: impl FnOnce(&mut [u8; SK_LEN], &mut [u8; PK_LEN]) -> Result<(), PKIXError>,
    ) -> Result<PrivateKeyInfo<'s>, PKIXError> {
        scratch.fill(0);
        let required = scratch_len(SK_LEN, PK_LEN);
        let short = || Error::new(ErrorKind::InsufficientSize { required }, 0);
        let split = scratch.len().checked_sub(SK_LEN + PK_LEN).ok_or_else(short)?;
        let (out, raw) = scratch.split_at_mut(split);
        let (sk, pk) = raw.split_at_mut(SK_LEN);
        let (Ok(sk), Ok(pk)) =
            (<&mut [u8; SK_LEN]>::try_from(sk), <&mut [u8; PK_LEN]>::try_from(pk))
        else {
            return Err(short().into());
        };
        let written = fill(sk, pk).and_then(|()| {
            let key = ECPrivateKey {
                version: 1,
                private_key: OctetString::new(sk),
                parameters: Some(C::OID),
                public_key: Some(BitString::new(0, pk)?),
            };
            // Whatever the encoder was short by, the caller is short of the scratch.
            Ok(encode_to_slice(&key, out).map_err(|_| short())?.len())
        });
        // The scalar's working copy goes whatever happened.
        sk.fill(0);
        pk.fill(0);
        let len = match written {
            Ok(len) => len,
            Err(e) => {
                out.fill(0);
                return Err(e);
            }
        };
        let algorithm = AlgorithmIdentifier {
            algorithm: oid::ID_EC_PUBLIC_KEY,
            parameters: Some(AlgorithmParameters::OID(C::OID)),
        };
        Ok(PrivateKeyInfo::new(algorithm, scratch.get(..len).unwrap_or_default()))
    }

    /// The scalar and point the `ECPrivateKey` is made from, and the `ECPrivateKey`: the two
    /// again with at most 30 octets around them, which is a SEQUENCE header (4), the
    /// version (3), the headers of the scalar's OCTET STRING (3), of `[0]` and a curve
    /// identifier of up to 9 octets (13), and of `[1]` and the BIT STRING with its count
    /// of unused bits (7).
    const fn scratch_len(sk_len: usize, pk_len: usize) -> usize {
        2 * (sk_len + pk_len) + 30
    }

    const UNFILLED: PKIXError = PKIXError::InvalidForCreation("the key was never filled");

    impl<C, H, const SK_LEN: usize, const PK_LEN: usize> PKCS8PrivateKey for ECDSAPrivateKey<C, H>
    where
        C: NamedCurve
            + ECDSACurve
            + Curve<ScalarBytes = [u8; SK_LEN], PkUncompressed = [u8; PK_LEN]>,
        H: ECDSAHash,
    {
        fn from_private_key_info(info: &PrivateKeyInfo<'_>) -> Result<Self, PKIXError> {
            let (scalar, public) = scalar_of::<C>(info, PKIXError::from)?;
            let key = Self::from_bytes(scalar)?;
            for public in public.into_iter().flatten() {
                let public: ECDSAPublicKey<C, H> = PublicKey::from_bytes(public)?;
                if public != key.pub_key()? {
                    return Err(KeyDecodingError(NOT_THE_KEYS).into());
                }
            }
            Ok(key)
        }
    }

    impl<C, H, const SK_LEN: usize, const PK_LEN: usize> ExportablePrivateKey for ECDSAPrivateKey<C, H>
    where
        C: NamedCurve
            + ECDSACurve
            + Curve<ScalarBytes = [u8; SK_LEN], PkUncompressed = [u8; PK_LEN]>,
        H: ECDSAHash,
    {
        const PRIVATE_KEY_INFO_SCRATCH_LEN: usize = scratch_len(SK_LEN, PK_LEN);

        fn to_private_key_info<'s>(
            &self,
            scratch: &'s mut [u8],
        ) -> Result<PrivateKeyInfo<'s>, PKIXError> {
            info_of::<C, SK_LEN, PK_LEN>(scratch, |sk, pk| {
                self.pub_key().map_err(|_| UNFILLED)?.encode_out(pk);
                self.encode_out(sk);
                Ok(())
            })
        }
    }

    impl<C, const SK_LEN: usize, const PK_LEN: usize> PKCS8PrivateKey for ECCDHPrivateKey<C>
    where
        C: NamedCurve + Curve<ScalarBytes = [u8; SK_LEN], PkUncompressed = [u8; PK_LEN]>,
    {
        fn from_private_key_info(info: &PrivateKeyInfo<'_>) -> Result<Self, PKIXError> {
            let (scalar, public) = scalar_of::<C>(info, key_agreement)?;
            let key = Self::from_bytes(scalar).map_err(key_agreement)?;
            for public in public.into_iter().flatten() {
                let public: ECCDHPublicKey<C> =
                    PublicKey::from_bytes(public).map_err(key_agreement)?;
                if public != key.pub_key()? {
                    return Err(key_agreement(KeyDecodingError(NOT_THE_KEYS)));
                }
            }
            Ok(key)
        }
    }

    impl<C, const SK_LEN: usize, const PK_LEN: usize> ExportablePrivateKey for ECCDHPrivateKey<C>
    where
        C: NamedCurve + Curve<ScalarBytes = [u8; SK_LEN], PkUncompressed = [u8; PK_LEN]>,
    {
        const PRIVATE_KEY_INFO_SCRATCH_LEN: usize = scratch_len(SK_LEN, PK_LEN);

        fn to_private_key_info<'s>(
            &self,
            scratch: &'s mut [u8],
        ) -> Result<PrivateKeyInfo<'s>, PKIXError> {
            info_of::<C, SK_LEN, PK_LEN>(scratch, |sk, pk| {
                self.pub_key().map_err(|_| UNFILLED)?.encode_out(pk);
                self.encode_out(sk);
                Ok(())
            })
        }
    }

    const NOT_THE_KEYS: &str = "the public key is not the private key's";

    /// A key agreement key's decoding error.
    fn key_agreement(e: KeyDecodingError) -> PKIXError {
        PKIXError::KeyAgreement(e.into())
    }
}

/// The private keys of RFC 8410: the X25519 and X448 keys (feature `ecdh`) and the Ed25519
/// and Ed448 keys (feature `eddsa`).
#[cfg(any(feature = "ecdh", feature = "eddsa"))]
mod rfc8410 {
    use bouncycastle_core::errors::KeyDecodingError;
    use bouncycastle_core::traits::{PrivateKey, PublicKey};
    #[cfg(feature = "eddsa")]
    use bouncycastle_ec::ed448::{Ed448PrivateKey, Ed448PublicKey};
    #[cfg(feature = "eddsa")]
    use bouncycastle_ec::ed25519::{Ed25519PrivateKey, Ed25519PublicKey};
    #[cfg(feature = "ecdh")]
    use bouncycastle_ec::x448::{X448PrivateKey, X448PublicKey};
    #[cfg(feature = "ecdh")]
    use bouncycastle_ec::x25519::{X25519PrivateKey, X25519PublicKey};

    use crate::PKIXError;
    use crate::asn1::{Config, Error, ErrorKind, OID, OctetString, decode_from_slice};
    use crate::pkcs::PrivateKeyInfo;
    use crate::pkcs::algorithms::{ExportablePrivateKey, PKCS8PrivateKey};
    use crate::x509::{AlgorithmIdentifier, oid};

    /// A key agreement key's refusal.
    #[cfg(feature = "ecdh")]
    fn malformed(what: &'static str) -> PKIXError {
        PKIXError::KeyAgreement(KeyDecodingError(what).into())
    }

    /// A signing key's refusal.
    #[cfg(feature = "eddsa")]
    fn malformed_signing(what: &'static str) -> PKIXError {
        PKIXError::Signature(KeyDecodingError(what).into())
    }

    /// The key octets of `info`, a key of `algorithm`, which has no parameters, and the
    /// public key it carries, if it does: "the private key is wrapped in a CurvePrivateKey
    /// object and wrapped by the OCTET STRING of the 'privateKey' field", with
    /// `CurvePrivateKey ::= OCTET STRING` (RFC 8410 Section 7).
    fn octets_of<'a>(
        info: &PrivateKeyInfo<'a>,
        algorithm: OID<'static>,
        malformed: fn(&'static str) -> PKIXError,
    ) -> Result<(&'a [u8], Option<&'a [u8]>), PKIXError> {
        if info.private_key_algorithm != AlgorithmIdentifier::new(algorithm) {
            return Err(PKIXError::AlgorithmMismatch);
        }
        let key: OctetString<'a> = decode_from_slice(info.private_key.as_bytes(), &Config::DER)?;
        let public = match &info.public_key {
            Some(bits) if bits.unused_bits() != 0 => {
                return Err(malformed("the public key has unused bits"));
            }
            Some(bits) => Some(bits.data()),
            None => None,
        };
        Ok((key.as_bytes(), public))
    }

    /// The `v1` `PrivateKeyInfo` of the `LEN` key octets `fill` writes.
    fn info_of<'s, const LEN: usize>(
        scratch: &'s mut [u8],
        algorithm: OID<'static>,
        fill: impl FnOnce(&mut [u8; LEN]) -> Result<(), PKIXError>,
    ) -> Result<PrivateKeyInfo<'s>, PKIXError> {
        scratch.fill(0);
        let short = || Error::new(ErrorKind::InsufficientSize { required: LEN + 2 }, 0);
        let (header, rest) = scratch.split_at_mut_checked(2).ok_or_else(short)?;
        let key = rest.get_mut(..LEN).and_then(|key| <&mut [u8; LEN]>::try_from(key).ok());
        let key = key.ok_or_else(short)?;
        if let Err(e) = fill(key) {
            key.fill(0);
            return Err(e);
        }
        // The OCTET STRING's tag and its length, which is under 128.
        header.copy_from_slice(&[0x04, u8::try_from(LEN).unwrap_or(0)]);
        let encoded = scratch.get(..LEN + 2).unwrap_or_default();
        Ok(PrivateKeyInfo::new(AlgorithmIdentifier::new(algorithm), encoded))
    }

    const UNFILLED: PKIXError = PKIXError::InvalidForCreation("the key was never filled");

    #[cfg(feature = "ecdh")]
    impl PKCS8PrivateKey for X25519PrivateKey {
        fn from_private_key_info(info: &PrivateKeyInfo<'_>) -> Result<Self, PKIXError> {
            let (octets, public) = octets_of(info, oid::ID_X25519, malformed)?;
            let key = Self::from_bytes(octets).map_err(|e| PKIXError::KeyAgreement(e.into()))?;
            if let Some(public) = public {
                let public = X25519PublicKey::from_bytes(public)
                    .map_err(|e| PKIXError::KeyAgreement(e.into()))?;
                if public != key.pub_key()? {
                    return Err(malformed("the public key is not the private key's"));
                }
            }
            Ok(key)
        }
    }

    /// The key is written clamped, as [`PrivateKey::encode_out`] gives it: the same key as
    /// the octets it was read from.
    #[cfg(feature = "ecdh")]
    impl ExportablePrivateKey for X25519PrivateKey {
        const PRIVATE_KEY_INFO_SCRATCH_LEN: usize = 34;

        fn to_private_key_info<'s>(
            &self,
            scratch: &'s mut [u8],
        ) -> Result<PrivateKeyInfo<'s>, PKIXError> {
            info_of::<32>(scratch, oid::ID_X25519, |key| {
                self.pub_key().map_err(|_| UNFILLED)?;
                self.encode_out(key);
                Ok(())
            })
        }
    }

    #[cfg(feature = "ecdh")]
    impl PKCS8PrivateKey for X448PrivateKey {
        fn from_private_key_info(info: &PrivateKeyInfo<'_>) -> Result<Self, PKIXError> {
            let (octets, public) = octets_of(info, oid::ID_X448, malformed)?;
            let key = Self::from_bytes(octets).map_err(|e| PKIXError::KeyAgreement(e.into()))?;
            if let Some(public) = public {
                let public = X448PublicKey::from_bytes(public)
                    .map_err(|e| PKIXError::KeyAgreement(e.into()))?;
                if public != key.pub_key()? {
                    return Err(malformed("the public key is not the private key's"));
                }
            }
            Ok(key)
        }
    }

    /// As the X25519 key's.
    #[cfg(feature = "ecdh")]
    impl ExportablePrivateKey for X448PrivateKey {
        const PRIVATE_KEY_INFO_SCRATCH_LEN: usize = 58;

        fn to_private_key_info<'s>(
            &self,
            scratch: &'s mut [u8],
        ) -> Result<PrivateKeyInfo<'s>, PKIXError> {
            info_of::<56>(scratch, oid::ID_X448, |key| {
                self.pub_key().map_err(|_| UNFILLED)?;
                self.encode_out(key);
                Ok(())
            })
        }
    }

    /// The 32-octet seed in a `CurvePrivateKey` (RFC 8410 Section 7).
    #[cfg(feature = "eddsa")]
    impl PKCS8PrivateKey for Ed25519PrivateKey {
        fn from_private_key_info(info: &PrivateKeyInfo<'_>) -> Result<Self, PKIXError> {
            let (octets, public) = octets_of(info, oid::ID_ED25519, malformed_signing)?;
            let key = Self::from_bytes(octets).map_err(|e| PKIXError::Signature(e.into()))?;
            if let Some(public) = public {
                let public = Ed25519PublicKey::from_bytes(public)
                    .map_err(|e| PKIXError::Signature(e.into()))?;
                if public != key.pub_key()? {
                    return Err(malformed_signing("the public key is not the private key's"));
                }
            }
            Ok(key)
        }
    }

    #[cfg(feature = "eddsa")]
    impl ExportablePrivateKey for Ed25519PrivateKey {
        const PRIVATE_KEY_INFO_SCRATCH_LEN: usize = 34;

        fn to_private_key_info<'s>(
            &self,
            scratch: &'s mut [u8],
        ) -> Result<PrivateKeyInfo<'s>, PKIXError> {
            info_of::<32>(scratch, oid::ID_ED25519, |key| {
                self.pub_key().map_err(|_| UNFILLED)?;
                self.encode_out(key);
                Ok(())
            })
        }
    }

    /// The 57-octet seed in a `CurvePrivateKey` (RFC 8410 Section 7).
    #[cfg(feature = "eddsa")]
    impl PKCS8PrivateKey for Ed448PrivateKey {
        fn from_private_key_info(info: &PrivateKeyInfo<'_>) -> Result<Self, PKIXError> {
            let (octets, public) = octets_of(info, oid::ID_ED448, malformed_signing)?;
            let key = Self::from_bytes(octets).map_err(|e| PKIXError::Signature(e.into()))?;
            if let Some(public) = public {
                let public = Ed448PublicKey::from_bytes(public)
                    .map_err(|e| PKIXError::Signature(e.into()))?;
                if public != key.pub_key()? {
                    return Err(malformed_signing("the public key is not the private key's"));
                }
            }
            Ok(key)
        }
    }

    #[cfg(feature = "eddsa")]
    impl ExportablePrivateKey for Ed448PrivateKey {
        const PRIVATE_KEY_INFO_SCRATCH_LEN: usize = 59;

        fn to_private_key_info<'s>(
            &self,
            scratch: &'s mut [u8],
        ) -> Result<PrivateKeyInfo<'s>, PKIXError> {
            info_of::<57>(scratch, oid::ID_ED448, |key| {
                self.pub_key().map_err(|_| UNFILLED)?;
                self.encode_out(key);
                Ok(())
            })
        }
    }
}

#[cfg(feature = "rsa")]
pub(crate) use rsa::rsa_modulus_len;
#[cfg(feature = "rsa")]
pub use rsa::rsa_private_components_from_info;

#[cfg(feature = "rsa")]
mod rsa {
    use bouncycastle_core::errors::{KeyMaterialError, SignatureError};
    use bouncycastle_core::traits::PrivateKey;
    use bouncycastle_modexp::rsa::{
        RSAPrivateComponents, RSAPrivateKey, RSAPublicComponents, RSASignatureAlgorithm,
        RSASigningSize, RSASize,
    };
    use bouncycastle_utils::secret::Secret;

    use crate::PKIXError;
    use crate::asn1::{Any, Asn1, Config, Error, ErrorKind, Int, Null};
    use crate::asn1::{decode_from_slice, encode_to_slice};
    use crate::pkcs::PrivateKeyInfo;
    use crate::pkcs::algorithms::{ExportablePrivateKey, PKCS8PrivateKey};
    use crate::x509::{AlgorithmIdentifier, AlgorithmParameters, oid};

    /// `RSAPrivateKey` (RFC 8017 Appendix A.1.2). No `Debug`: it is the key.
    #[derive(Asn1)]
    struct RsaPrivateKey<'a> {
        version: u8,
        modulus: Int<'a>,
        public_exponent: Int<'a>,
        private_exponent: Int<'a>,
        prime1: Int<'a>,
        prime2: Int<'a>,
        exponent1: Int<'a>,
        exponent2: Int<'a>,
        coefficient: Int<'a>,
        other_prime_infos: Option<Any<'a>>,
    }

    /// `RSAPublicKey` (RFC 8017 Appendix A.1.1), as a `PrivateKeyInfo`'s public key has it.
    #[derive(Asn1)]
    struct RsaPublicKey<'a> {
        modulus: Int<'a>,
        public_exponent: Int<'a>,
    }

    fn malformed(what: &'static str) -> PKIXError {
        PKIXError::Signature(SignatureError::DecodingError(what))
    }

    /// The private key of `info`, an `rsaEncryption` key with NULL parameters whose modulus
    /// is `K`'s size, built from its primes, CRT exponents and coefficient (RFC 8017
    /// Appendix A.1.2) and validated as
    /// [`RSAPrivateComponents::from_crt_components`] validates them. The modulus must be
    /// the primes' product, and a public key in `info` must be the key's. The
    /// `privateExponent` must be a private exponent of the key, as
    /// [`RSAPrivateComponents::check_private_exponent_be`] checks one, and is not kept: the
    /// key works by the CRT values.
    /// An `id-RSASSA-PSS` key (RFC 4055) is refused.
    ///
    /// # Errors
    /// [`PKIXError::AlgorithmMismatch`] if the algorithm is not `rsaEncryption` with NULL
    /// parameters, [`PKIXError::ASN1`] if the private key is not an `RSAPrivateKey`, and
    /// [`PKIXError::Signature`] if it is a multi-prime key, its values are not a key of
    /// `K`'s size, or its modulus, private exponent or public key is another key's.
    pub fn rsa_private_components_from_info<K: RSASigningSize>(
        info: &PrivateKeyInfo<'_>,
    ) -> Result<RSAPrivateComponents<K>, PKIXError> {
        let algorithm = &info.private_key_algorithm;
        let rsa_encryption = algorithm.algorithm == oid::RSA_ENCRYPTION
            && matches!(algorithm.parameters, Some(AlgorithmParameters::Null(_)));
        if !rsa_encryption {
            return Err(PKIXError::AlgorithmMismatch);
        }
        let key: RsaPrivateKey<'_> = decode_from_slice(info.private_key.as_bytes(), &Config::BER)?;
        // "It SHALL be 0 for this version of the document, unless multi-prime is used".
        if key.version != 0 || key.other_prime_infos.is_some() {
            return Err(malformed("a multi-prime RSA key is not supported"));
        }
        let components = RSAPrivateComponents::<K>::from_be_crt(
            key.prime1.unsigned_bytes()?,
            key.prime2.unsigned_bytes()?,
            key.exponent1.unsigned_bytes()?,
            key.exponent2.unsigned_bytes()?,
            key.coefficient.unsigned_bytes()?,
            key.public_exponent.unsigned_bytes()?,
        )?;
        let is_the_keys = |modulus: &Int<'_>, exponent: &Int<'_>| {
            let public = RSAPublicComponents::<K>::from_be(
                modulus.unsigned_bytes()?,
                exponent.unsigned_bytes()?,
            )?;
            if public.n() != components.n() || public.e() != components.e() {
                return Err(malformed("the public key is not the private key's"));
            }
            Ok::<(), PKIXError>(())
        };
        is_the_keys(&key.modulus, &key.public_exponent)?;
        let not_the_keys = || malformed("the private exponent is not the private key's");
        let exponent = key.private_exponent.unsigned_bytes()?;
        let mut d = Secret::<K::Modulus>::new();
        let leading = d.as_ref().len().checked_sub(exponent.len()).ok_or_else(not_the_keys)?;
        d.as_mut().get_mut(leading..).ok_or_else(not_the_keys)?.copy_from_slice(exponent);
        components.check_private_exponent_be(&d).map_err(|_| not_the_keys())?;
        if let Some(bits) = &info.public_key {
            if bits.unused_bits() != 0 {
                return Err(malformed("the public key has unused bits"));
            }
            let public: RsaPublicKey<'_> = decode_from_slice(bits.data(), &Config::DER)?;
            is_the_keys(&public.modulus, &public.public_exponent)?;
        }
        Ok(components)
    }

    /// The length in octets of the modulus of the `rsaEncryption` key in `info`, as its
    /// `RSAPrivateKey` states it: what tells a reader which size to read the key as.
    ///
    /// # Errors
    /// [`PKIXError::AlgorithmMismatch`] and [`PKIXError::ASN1`] as
    /// [`rsa_private_components_from_info`].
    pub(crate) fn rsa_modulus_len(info: &PrivateKeyInfo<'_>) -> Result<usize, PKIXError> {
        let algorithm = &info.private_key_algorithm;
        let rsa_encryption = algorithm.algorithm == oid::RSA_ENCRYPTION
            && matches!(algorithm.parameters, Some(AlgorithmParameters::Null(_)));
        if !rsa_encryption {
            return Err(PKIXError::AlgorithmMismatch);
        }
        let key: RsaPrivateKey<'_> = decode_from_slice(info.private_key.as_bytes(), &Config::BER)?;
        Ok(key.modulus.unsigned_bytes()?.len())
    }

    /// Read from an `rsaEncryption` key as [`rsa_private_components_from_info`] reads it,
    /// under whichever scheme `A` is: the key's algorithm identifier does not say.
    impl<A> PKCS8PrivateKey for RSAPrivateKey<A>
    where
        A: RSASignatureAlgorithm,
        A::Size: RSASigningSize,
    {
        fn from_private_key_info(info: &PrivateKeyInfo<'_>) -> Result<Self, PKIXError> {
            Ok(Self::from_components(rsa_private_components_from_info(info)?))
        }
    }

    /// The octets of the eight integers of an `RSAPrivateKey` after its version, each with
    /// an octet before it for the `0x00` a leading one bit asks for: the modulus, the public
    /// exponent, the private exponent and five values of half the modulus length.
    const fn integers_len(k_len: usize) -> usize {
        2 * (k_len + 1) + (8 + 1) + 5 * (k_len / 2 + 1)
    }

    /// The scratch an `RSAPrivateKey` is written in: its integers twice, as they are laid
    /// out and as they are encoded, at most 37 octets of headers (a SEQUENCE header of 4,
    /// the version's 3, and 4 an integer but the public exponent, whose is 2), and the
    /// key's own encoding.
    const fn scratch_len(k_len: usize, sk_len: usize) -> usize {
        2 * integers_len(k_len) + 37 + sk_len
    }

    /// The minimal two's complement form of the unsigned integer after the first octet of
    /// `slot`, which is zero.
    fn minimal(slot: &[u8]) -> Result<Int<'_>, PKIXError> {
        let last = slot.len().saturating_sub(1);
        let first = slot.iter().position(|octet| *octet != 0).unwrap_or(last);
        let negative = slot.get(first).is_some_and(|octet| octet & 0x80 != 0);
        let from = if negative { first.saturating_sub(1) } else { first };
        Ok(Int::new(slot.get(from..).unwrap_or_default())?)
    }

    const UNFILLED: PKIXError = PKIXError::InvalidForCreation("the key was never filled");

    /// Written as a two-prime `RSAPrivateKey` (RFC 8017 Appendix A.1.2) under
    /// `rsaEncryption` with NULL parameters, whichever scheme `A` is, and with no public
    /// key beside it. The key keeps no private exponent: the one written is
    /// [`RSAPrivateComponents::private_exponent_be_out`]'s, the inverse of `e` modulo
    /// `LCM(p - 1, q - 1)`, so a key read with another of its private exponents is not
    /// written back octet for octet.
    ///
    /// # 🚨 Security Considerations 🚨
    /// Computing the exponent is not constant time in the key, as generating the key is
    /// not.
    impl<A, const K_LEN: usize, const SK_LEN: usize> ExportablePrivateKey for RSAPrivateKey<A>
    where
        A: RSASignatureAlgorithm,
        A::Size: RSASigningSize + RSASize<Modulus = [u8; K_LEN], PrivateKeyEncoded = [u8; SK_LEN]>,
    {
        const PRIVATE_KEY_INFO_SCRATCH_LEN: usize = scratch_len(K_LEN, SK_LEN);

        fn to_private_key_info<'s>(
            &self,
            scratch: &'s mut [u8],
        ) -> Result<PrivateKeyInfo<'s>, PKIXError> {
            scratch.fill(0);
            let required = Self::PRIVATE_KEY_INFO_SCRATCH_LEN;
            let short = || Error::new(ErrorKind::InsufficientSize { required }, 0);
            let work_len = integers_len(K_LEN) + SK_LEN;
            let split = scratch.len().checked_sub(work_len).ok_or_else(short)?;
            let (out, work) = scratch.split_at_mut(split);
            let written = write_rsa_private_key(self, out, work).map_err(|e| match e {
                PKIXError::ASN1(_) => short().into(),
                e => e,
            });
            // The components' working copies go whatever happened.
            work.fill(0);
            let len = match written {
                Ok(len) => len,
                Err(e) => {
                    out.fill(0);
                    return Err(e);
                }
            };
            let algorithm = AlgorithmIdentifier {
                algorithm: oid::RSA_ENCRYPTION,
                parameters: Some(AlgorithmParameters::Null(Null)),
            };
            Ok(PrivateKeyInfo::new(algorithm, scratch.get(..len).unwrap_or_default()))
        }
    }

    /// The `RSAPrivateKey` of `key` into `out`, and its length. `work` is
    /// `integers_len(K_LEN) + SK_LEN` octets of zero, and is left holding the key.
    fn write_rsa_private_key<A, const K_LEN: usize, const SK_LEN: usize>(
        key: &RSAPrivateKey<A>,
        out: &mut [u8],
        work: &mut [u8],
    ) -> Result<usize, PKIXError>
    where
        A: RSASignatureAlgorithm,
        A::Size: RSASigningSize + RSASize<Modulus = [u8; K_LEN], PrivateKeyEncoded = [u8; SK_LEN]>,
    {
        let short = || PKIXError::ASN1(Error::new(ErrorKind::InsufficientSize { required: 0 }, 0));
        let half = K_LEN / 2;
        let (integers, raw) = work.split_at_mut_checked(integers_len(K_LEN)).ok_or_else(short)?;
        let raw = <&mut [u8; SK_LEN]>::try_from(raw).map_err(|_| short())?;

        // n, e, d, then p, q, dP, dQ and qInv, each after one octet of zero.
        let (n, rest) = integers.split_at_mut_checked(K_LEN + 1).ok_or_else(short)?;
        let (e, rest) = rest.split_at_mut_checked(8 + 1).ok_or_else(short)?;
        let (d, crt) = rest.split_at_mut_checked(K_LEN + 1).ok_or_else(short)?;

        let d_out = d.get_mut(1..).and_then(|d| <&mut [u8; K_LEN]>::try_from(d).ok());
        key.components().private_exponent_be_out(d_out.ok_or_else(short)?).map_err(
            |e| match e {
                SignatureError::KeyMaterialError(KeyMaterialError::ActingOnZeroizedKey) => UNFILLED,
                e => PKIXError::Signature(e),
            },
        )?;
        let modulus = <A::Size as RSASize>::be_bytes_from_limbs(key.n());
        n.get_mut(1..).ok_or_else(short)?.copy_from_slice(&modulus);
        e.get_mut(1..).ok_or_else(short)?.copy_from_slice(&key.e().to_be_bytes());
        // The key's encoding is p || q || dP || dQ || qInv || e.
        key.encode_out(raw);
        for (slot, component) in crt.chunks_exact_mut(half + 1).zip(raw.chunks_exact(half)) {
            slot.get_mut(1..).ok_or_else(short)?.copy_from_slice(component);
        }

        let mut crt = crt.chunks_exact(half + 1);
        let mut next = || crt.next().ok_or_else(short).and_then(minimal);
        let encoded = RsaPrivateKey {
            version: 0,
            modulus: minimal(n)?,
            public_exponent: minimal(e)?,
            private_exponent: minimal(d)?,
            prime1: next()?,
            prime2: next()?,
            exponent1: next()?,
            exponent2: next()?,
            coefficient: next()?,
            other_prime_infos: None,
        };
        Ok(encode_to_slice(&encoded, out)?.len())
    }
}

#[cfg(feature = "slhdsa")]
mod slhdsa {
    use bouncycastle_core::errors::KeyDecodingError;
    use bouncycastle_core::traits::{KeyPairGenerator, PrivateKey};
    use bouncycastle_pqc::slhdsa::{PrivateKeyLen, SLHDSAPrivateKey};

    use crate::PKIXError;
    use crate::asn1::{Error, ErrorKind};
    use crate::operator::algorithms::SLHDSAParameterSet;
    use crate::pkcs::PrivateKeyInfo;
    use crate::pkcs::algorithms::{ExportablePrivateKey, PKCS8PrivateKey};
    use crate::x509::AlgorithmIdentifier;

    /// RFC 9909 Section 7: under the parameter set's identifier with no parameters, "the
    /// privateKey OCTET STRING contains the raw octet string encoding of the private key",
    /// "SK.seed || SK.prf || PK.seed || PK.root", with nothing wrapped around it. A public
    /// key in `info` must be the one the private key carries. The key is checked for its
    /// length and for a PK.root that is not all zeros: that PK.root belongs to SK.seed and
    /// PK.seed is `SLHDSATrait::keypair_consistency_check`'s to say.
    impl<P, const SK_LEN: usize> PKCS8PrivateKey for SLHDSAPrivateKey<P>
    where
        P: SLHDSAParameterSet<SkEncoded = [u8; SK_LEN]> + PrivateKeyLen<SK_LEN>,
    {
        fn from_private_key_info(info: &PrivateKeyInfo<'_>) -> Result<Self, PKIXError> {
            if info.private_key_algorithm != AlgorithmIdentifier::new(P::ALGORITHM) {
                return Err(PKIXError::AlgorithmMismatch);
            }
            let octets = info.private_key.as_bytes();
            let key = <Self as PrivateKey<SK_LEN>>::from_bytes(octets)
                .map_err(|e| PKIXError::Signature(e.into()))?;
            // A PK.root of zeros, the last of the four parts, is how the key's type holds no
            // key.
            if octets.get(SK_LEN / 4 * 3..).is_some_and(|root| root.iter().all(|&b| b == 0)) {
                return Err(PKIXError::Signature(
                    KeyDecodingError("the private key's root is all zeros").into(),
                ));
            }
            if let Some(public) = &info.public_key {
                // PK.seed || PK.root is the second half of the private key's four parts.
                let carried = octets.get(SK_LEN / 2..).unwrap_or(&[]);
                if public.unused_bits() != 0 || public.data() != carried {
                    return Err(PKIXError::Signature(
                        KeyDecodingError("the public key is not the private key's").into(),
                    ));
                }
            }
            Ok(key)
        }
    }

    /// Written without the public key, which the private key's octets already hold.
    impl<P, const SK_LEN: usize> ExportablePrivateKey for SLHDSAPrivateKey<P>
    where
        P: SLHDSAParameterSet<SkEncoded = [u8; SK_LEN]> + PrivateKeyLen<SK_LEN>,
    {
        const PRIVATE_KEY_INFO_SCRATCH_LEN: usize = SK_LEN;

        fn to_private_key_info<'s>(
            &self,
            scratch: &'s mut [u8],
        ) -> Result<PrivateKeyInfo<'s>, PKIXError> {
            scratch.fill(0);
            let short = || Error::new(ErrorKind::InsufficientSize { required: SK_LEN }, 0);
            let key = scratch.first_chunk_mut::<SK_LEN>().ok_or_else(short)?;
            self.pub_key()
                .map_err(|_| PKIXError::InvalidForCreation("the key was never filled"))?;
            self.encode_out(key);
            Ok(PrivateKeyInfo::new(AlgorithmIdentifier::new(P::ALGORITHM), key))
        }
    }
}
