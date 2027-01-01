//! The workspace's signature algorithms bound to their identifiers: ECDSA with SHA-2 over the
//! seven curves (feature `ecdsa`), Ed25519 and Ed448 (feature `eddsa`), ML-DSA (feature
//! `mldsa`), the 18 Composite ML-DSA algorithms (feature `mldsa_composite`), RSASSA-PKCS1-v1_5
//! with SHA-2 and RSASSA-PSS (feature `rsa`), pure SLH-DSA (feature `slhdsa`), and SM2 with
//! SM3 (feature `sm2`). The `SubjectPublicKeyInfo` forms of their public keys are in
//! [`crate::x509::algorithms`].

#[cfg(any(feature = "ecdsa", feature = "mldsa", feature = "rsa", feature = "slhdsa"))]
use crate::asn1::{Error, ErrorKind};

#[cfg(feature = "ecdsa")]
pub use self::ecdsa::ECDSAWithSHA2;
#[cfg(feature = "mldsa")]
pub use self::mldsa::MLDSAParameterSet;
#[cfg(feature = "mldsa_composite")]
pub use self::mldsa_composite::CompositeMLDSAAlgorithm;
#[cfg(feature = "mldsa_composite")]
pub(crate) use self::mldsa_composite::{TradPrivateKeyEncoding, TradPublicKeyEncoding};
#[cfg(feature = "rsa")]
pub(crate) use self::rsa::{
    OAEPFunctions, oaep_identifier, pss_identifier, pss_key_allows, same_pss_parameters,
};
#[cfg(feature = "rsa")]
pub use self::rsa::{RSA_PSSHash, RSA_PSSParameters, RSAWithSHA2};
#[cfg(feature = "slhdsa")]
pub use self::slhdsa::SLHDSAParameterSet;

#[cfg(any(feature = "ecdsa", feature = "mldsa", feature = "rsa", feature = "slhdsa"))]
fn insufficient(required: usize) -> crate::PKIXError {
    Error::new(ErrorKind::InsufficientSize { required }, 0).into()
}

#[cfg(any(feature = "ecdsa", feature = "mldsa", feature = "slhdsa"))]
mod sealed {
    pub trait Sealed {}
}

/// A signature value that is the key's signature as it stands.
#[cfg(any(feature = "eddsa", feature = "mldsa", feature = "rsa", feature = "slhdsa"))]
fn raw_out<const SIG_LEN: usize>(
    signature: &[u8; SIG_LEN],
    out: &mut [u8],
) -> Result<usize, crate::PKIXError> {
    let dst = out.get_mut(..SIG_LEN).ok_or_else(|| insufficient(SIG_LEN))?;
    dst.copy_from_slice(signature);
    Ok(SIG_LEN)
}

#[cfg(any(feature = "eddsa", feature = "mldsa", feature = "rsa", feature = "slhdsa"))]
fn raw_from<const SIG_LEN: usize>(
    value: &[u8],
    out: &mut [u8; SIG_LEN],
) -> Result<usize, crate::PKIXError> {
    if value.len() != SIG_LEN {
        return Err(crate::PKIXError::Signature(
            bouncycastle_core::errors::SignatureError::DecodingError(
                "the signature value is not the algorithm's length",
            ),
        ));
    }
    out.copy_from_slice(value);
    Ok(SIG_LEN)
}

#[cfg(feature = "ecdsa")]
mod ecdsa {
    use crate::asn1::OID;
    use bouncycastle_core::traits::{AlgorithmOID, HashAlgParams, HashOneShot};
    use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512};
    use bouncycastle_ec::ecdsa::der;
    use bouncycastle_ec::ecdsa::{ECDSA, ECDSACurve, ECDSAHash};

    use super::{insufficient, sealed};
    use crate::PKIXError;
    use crate::operator::PKIXSignatureAlgorithm;
    use crate::x509::oid;

    /// A SHA-2 hash ECDSA signs certificates with, naming its `ecdsa-with-SHA*` identifier
    /// (RFC 5758 Section 3.2). Implemented for SHA-224, SHA-256, SHA-384 and SHA-512.
    pub trait ECDSAWithSHA2:
        ECDSAHash + HashOneShot + HashAlgParams + AlgorithmOID + sealed::Sealed
    {
        /// The signature algorithm's identifier.
        const ALGORITHM: OID<'static>;
    }

    impl sealed::Sealed for SHA224 {}
    impl ECDSAWithSHA2 for SHA224 {
        const ALGORITHM: OID<'static> = oid::ECDSA_WITH_SHA224;
    }

    impl sealed::Sealed for SHA256 {}
    impl ECDSAWithSHA2 for SHA256 {
        const ALGORITHM: OID<'static> = oid::ECDSA_WITH_SHA256;
    }

    impl sealed::Sealed for SHA384 {}
    impl ECDSAWithSHA2 for SHA384 {
        const ALGORITHM: OID<'static> = oid::ECDSA_WITH_SHA384;
    }

    impl sealed::Sealed for SHA512 {}
    impl ECDSAWithSHA2 for SHA512 {
        const ALGORITHM: OID<'static> = oid::ECDSA_WITH_SHA512;
    }

    /// The signature value is the DER `Ecdsa-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }`
    /// of RFC 3279 Section 2.2.3 (RFC 5758 Section 3.2), converted to and from the key's raw
    /// `r || s` through [`bouncycastle_ec::ecdsa::der`].
    impl<C, H, const SIG_LEN: usize> PKIXSignatureAlgorithm<SIG_LEN> for ECDSA<C, H>
    where
        C: ECDSACurve<Signature = [u8; SIG_LEN]>,
        H: ECDSAWithSHA2,
    {
        type Digest = H;
        const ALGORITHM: OID<'static> = H::ALGORITHM;
        const MAX_SIGNATURE_VALUE_LEN: usize = der::max_len(SIG_LEN / 2);

        fn no_context<'c>() -> Self::Context<'c> {}

        fn signature_value_out(
            signature: &[u8; SIG_LEN],
            out: &mut [u8],
        ) -> Result<usize, PKIXError> {
            let required = Self::MAX_SIGNATURE_VALUE_LEN;
            // `der::encode` needs the full `max_len` even when the result is shorter.
            let dst = out.get_mut(..required).ok_or_else(|| insufficient(required))?;
            Ok(der::encode(signature, dst)?)
        }

        fn signature_from_value(value: &[u8], out: &mut [u8; SIG_LEN]) -> Result<usize, PKIXError> {
            Ok(der::decode(value, out)?)
        }
    }
}

#[cfg(feature = "sm2")]
mod sm2 {
    use bouncycastle_digest::sm3::SM3;
    use bouncycastle_ec::ecdsa::der;
    use bouncycastle_ec::sm2::{SIG_LEN, SM2, SM2SignerId};

    use super::insufficient;
    use crate::PKIXError;
    use crate::asn1::OID;
    use crate::operator::PKIXSignatureAlgorithm;
    use crate::operator::sm2::DEFAULT_SIGNER_ID;
    use crate::x509::oid;

    /// SM2 with SM3 and absent parameters, SM3 the CMS digest. The signature value is the
    /// DER `SEQUENCE { r INTEGER, s INTEGER }` the ECDSA algorithms use, which is what
    /// OpenSSL 3.0 and Bouncy Castle Java (`StandardDSAEncoding`) write and read; no
    /// specification was to hand for it. The context is the signer's identifier, which
    /// here is [`DEFAULT_SIGNER_ID`]: the signer and the verifier provider of
    /// [`crate::operator::sm2`] take another.
    impl PKIXSignatureAlgorithm<SIG_LEN> for SM2 {
        type Digest = SM3;
        const ALGORITHM: OID<'static> = oid::SM2_WITH_SM3;
        const MAX_SIGNATURE_VALUE_LEN: usize = der::max_len(SIG_LEN / 2);

        fn no_context<'c>() -> SM2SignerId<'c> {
            DEFAULT_SIGNER_ID
        }

        fn signature_value_out(
            signature: &[u8; SIG_LEN],
            out: &mut [u8],
        ) -> Result<usize, PKIXError> {
            let required = Self::MAX_SIGNATURE_VALUE_LEN;
            // `der::encode` needs the full `max_len` even when the result is shorter.
            let dst = out.get_mut(..required).ok_or_else(|| insufficient(required))?;
            Ok(der::encode(signature, dst)?)
        }

        fn signature_from_value(value: &[u8], out: &mut [u8; SIG_LEN]) -> Result<usize, PKIXError> {
            Ok(der::decode(value, out)?)
        }
    }
}

#[cfg(feature = "eddsa")]
mod eddsa {
    use bouncycastle_digest::sha2::SHA512;
    use bouncycastle_digest::sha3::SHAKE256;
    use bouncycastle_ec::ed448::{self, Ed448};
    use bouncycastle_ec::ed25519::{self, Ed25519};

    use super::{raw_from, raw_out};
    use crate::PKIXError;
    use crate::asn1::OID;
    use crate::operator::PKIXSignatureAlgorithm;
    use crate::x509::{AlgorithmIdentifier, oid};

    /// `id-Ed25519` with no parameters, the value the raw signature (RFC 8410 Sections 3
    /// and 6), and SHA-512 the CMS digest (RFC 8419 Section 2.3).
    impl PKIXSignatureAlgorithm<{ ed25519::SIG_LEN }> for Ed25519 {
        type Digest = SHA512;
        const ALGORITHM: OID<'static> = oid::ID_ED25519;
        const MAX_SIGNATURE_VALUE_LEN: usize = ed25519::SIG_LEN;
        const VALUE_IS_SIGNATURE: bool = true;

        fn no_context<'c>() -> Self::Context<'c> {}

        fn signature_value_out(
            signature: &[u8; ed25519::SIG_LEN],
            out: &mut [u8],
        ) -> Result<usize, PKIXError> {
            raw_out(signature, out)
        }

        fn signature_from_value(
            value: &[u8],
            out: &mut [u8; ed25519::SIG_LEN],
        ) -> Result<usize, PKIXError> {
            raw_from(value, out)
        }
    }

    /// `id-Ed448` likewise, with SHAKE256 at 512 bits the CMS digest, which a signer names
    /// as `id-shake256-len` (RFC 8419 Section 3.1).
    impl PKIXSignatureAlgorithm<{ ed448::SIG_LEN }> for Ed448 {
        type Digest = SHAKE256;
        const ALGORITHM: OID<'static> = oid::ID_ED448;
        const MAX_SIGNATURE_VALUE_LEN: usize = ed448::SIG_LEN;
        const VALUE_IS_SIGNATURE: bool = true;

        fn no_context<'c>() -> Self::Context<'c> {
            &[]
        }

        fn digest_algorithm_identifier() -> Result<AlgorithmIdentifier<'static>, PKIXError> {
            Ok(crate::operator::eddsa::shake256_len_512())
        }

        fn signature_value_out(
            signature: &[u8; ed448::SIG_LEN],
            out: &mut [u8],
        ) -> Result<usize, PKIXError> {
            raw_out(signature, out)
        }

        fn signature_from_value(
            value: &[u8],
            out: &mut [u8; ed448::SIG_LEN],
        ) -> Result<usize, PKIXError> {
            raw_from(value, out)
        }
    }
}

#[cfg(feature = "mldsa")]
mod mldsa {
    use crate::asn1::OID;
    use bouncycastle_digest::sha2::SHA512;
    use bouncycastle_pqc::mldsa::{
        MLDSA44, MLDSA44_SIG_LEN, MLDSA65, MLDSA65_SIG_LEN, MLDSA87, MLDSA87_SIG_LEN,
    };

    use super::{raw_from, raw_out, sealed};
    use crate::PKIXError;
    use crate::operator::PKIXSignatureAlgorithm;
    use crate::x509::oid;

    /// One of ML-DSA-44, -65 and -87 (RFC 9881), whose identifier names both the signature
    /// algorithm and the public key.
    pub trait MLDSAParameterSet<const SIG_LEN: usize>:
        PKIXSignatureAlgorithm<SIG_LEN> + sealed::Sealed
    {
    }

    // The signature value is the raw ML-DSA signature (RFC 9881 Section 3).
    impl sealed::Sealed for MLDSA44 {}
    impl MLDSAParameterSet<MLDSA44_SIG_LEN> for MLDSA44 {}
    impl PKIXSignatureAlgorithm<MLDSA44_SIG_LEN> for MLDSA44 {
        type Digest = SHA512;
        const ALGORITHM: OID<'static> = oid::ID_ML_DSA_44;
        const MAX_SIGNATURE_VALUE_LEN: usize = MLDSA44_SIG_LEN;
        const VALUE_IS_SIGNATURE: bool = true;

        fn no_context<'c>() -> Self::Context<'c> {
            &[]
        }

        fn signature_value_out(
            signature: &[u8; MLDSA44_SIG_LEN],
            out: &mut [u8],
        ) -> Result<usize, PKIXError> {
            raw_out(signature, out)
        }

        fn signature_from_value(
            value: &[u8],
            out: &mut [u8; MLDSA44_SIG_LEN],
        ) -> Result<usize, PKIXError> {
            raw_from(value, out)
        }
    }

    impl sealed::Sealed for MLDSA65 {}
    impl MLDSAParameterSet<MLDSA65_SIG_LEN> for MLDSA65 {}
    impl PKIXSignatureAlgorithm<MLDSA65_SIG_LEN> for MLDSA65 {
        type Digest = SHA512;
        const ALGORITHM: OID<'static> = oid::ID_ML_DSA_65;
        const MAX_SIGNATURE_VALUE_LEN: usize = MLDSA65_SIG_LEN;
        const VALUE_IS_SIGNATURE: bool = true;

        fn no_context<'c>() -> Self::Context<'c> {
            &[]
        }

        fn signature_value_out(
            signature: &[u8; MLDSA65_SIG_LEN],
            out: &mut [u8],
        ) -> Result<usize, PKIXError> {
            raw_out(signature, out)
        }

        fn signature_from_value(
            value: &[u8],
            out: &mut [u8; MLDSA65_SIG_LEN],
        ) -> Result<usize, PKIXError> {
            raw_from(value, out)
        }
    }

    impl sealed::Sealed for MLDSA87 {}
    impl MLDSAParameterSet<MLDSA87_SIG_LEN> for MLDSA87 {}
    impl PKIXSignatureAlgorithm<MLDSA87_SIG_LEN> for MLDSA87 {
        type Digest = SHA512;
        const ALGORITHM: OID<'static> = oid::ID_ML_DSA_87;
        const MAX_SIGNATURE_VALUE_LEN: usize = MLDSA87_SIG_LEN;
        const VALUE_IS_SIGNATURE: bool = true;

        fn no_context<'c>() -> Self::Context<'c> {
            &[]
        }

        fn signature_value_out(
            signature: &[u8; MLDSA87_SIG_LEN],
            out: &mut [u8],
        ) -> Result<usize, PKIXError> {
            raw_out(signature, out)
        }

        fn signature_from_value(
            value: &[u8],
            out: &mut [u8; MLDSA87_SIG_LEN],
        ) -> Result<usize, PKIXError> {
            raw_from(value, out)
        }
    }
}

#[cfg(feature = "rsa")]
mod rsa {
    use crate::asn1::{Any, Asn1, Config, Int, Null, OID};

    use bouncycastle_core::traits::{AlgorithmOID, HashAlgParams, HashOneShot};
    use bouncycastle_digest::sha1::SHA1;
    use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512};
    use bouncycastle_digest::sha3::{SHAKE128, SHAKE256};
    use bouncycastle_modexp::rsa::{
        Conventional, MGF1, NoSalt, PSSHash, PSSParams, RSASSA_PKCS1_v1_5, RSASSA_PSS, RSASize,
    };

    use super::{raw_from, raw_out};
    use crate::PKIXError;
    use crate::operator::PKIXSignatureAlgorithm;
    use crate::x509::oid;
    use crate::x509::{AlgorithmIdentifier, AlgorithmParameters};

    mod sealed {
        pub trait Sealed {}
    }

    /// A SHA-2 hash RSASSA-PKCS1-v1_5 signs certificates with, naming its
    /// `sha*WithRSAEncryption` identifier (RFC 4055 Section 5). Implemented for SHA-224,
    /// SHA-256, SHA-384 and SHA-512.
    pub trait RSAWithSHA2: HashOneShot + HashAlgParams + AlgorithmOID + sealed::Sealed {
        /// The signature algorithm's identifier.
        const ALGORITHM: OID<'static>;
    }

    impl sealed::Sealed for SHA224 {}
    impl RSAWithSHA2 for SHA224 {
        const ALGORITHM: OID<'static> = oid::SHA224_WITH_RSA_ENCRYPTION;
    }

    impl sealed::Sealed for SHA256 {}
    impl RSAWithSHA2 for SHA256 {
        const ALGORITHM: OID<'static> = oid::SHA256_WITH_RSA_ENCRYPTION;
    }

    impl sealed::Sealed for SHA384 {}
    impl RSAWithSHA2 for SHA384 {
        const ALGORITHM: OID<'static> = oid::SHA384_WITH_RSA_ENCRYPTION;
    }

    impl sealed::Sealed for SHA512 {}
    impl RSAWithSHA2 for SHA512 {
        const ALGORITHM: OID<'static> = oid::SHA512_WITH_RSA_ENCRYPTION;
    }

    /// The signature value is the signature as RFC 8017 Section 8.2.1 gives it, the length of
    /// the modulus. RFC 4055 Section 5 on the identifier: "the parameters MUST be NULL.
    /// Implementations MUST accept the parameters being absent as well as present."
    impl<K, H, const SIG_LEN: usize> PKIXSignatureAlgorithm<SIG_LEN> for RSASSA_PKCS1_v1_5<K, H>
    where
        K: RSASize<Modulus = [u8; SIG_LEN]>,
        H: RSAWithSHA2,
    {
        type Digest = H;
        const ALGORITHM: OID<'static> = H::ALGORITHM;
        const MAX_SIGNATURE_VALUE_LEN: usize = SIG_LEN;
        const VALUE_IS_SIGNATURE: bool = true;

        fn no_context<'c>() -> Self::Context<'c> {}

        fn signature_value_out(
            signature: &[u8; SIG_LEN],
            out: &mut [u8],
        ) -> Result<usize, PKIXError> {
            raw_out(signature, out)
        }

        fn signature_from_value(value: &[u8], out: &mut [u8; SIG_LEN]) -> Result<usize, PKIXError> {
            raw_from(value, out)
        }

        fn algorithm_identifier() -> AlgorithmIdentifier<'static> {
            AlgorithmIdentifier {
                algorithm: H::ALGORITHM,
                parameters: Some(AlgorithmParameters::Null(Null)),
            }
        }

        fn is_identified_by(algorithm: &AlgorithmIdentifier<'_>) -> bool {
            algorithm.algorithm == H::ALGORITHM
                && matches!(algorithm.parameters, None | Some(AlgorithmParameters::Null(_)))
        }
    }

    /// A hash `RSASSA-PSS-params` can name, as the message hash or as MGF1's: SHA-1,
    /// SHA-224, SHA-256, SHA-384 and SHA-512 (RFC 4055 Section 2.1: "no other one-way hash
    /// functions are supported by this specification").
    #[allow(non_camel_case_types)]
    pub trait RSA_PSSHash: HashOneShot + HashAlgParams + AlgorithmOID + sealed::Sealed {}

    impl sealed::Sealed for SHA1 {}
    impl RSA_PSSHash for SHA1 {}
    impl RSA_PSSHash for SHA224 {}
    impl RSA_PSSHash for SHA256 {}
    impl RSA_PSSHash for SHA384 {}
    impl RSA_PSSHash for SHA512 {}

    /// The RSASSA-PSS parameters over the message hash `H` that `RSASSA-PSS-params` can
    /// express (RFC 4055 Section 3.1): MGF1 over one of [`RSA_PSSHash`] and the salt length.
    /// Implemented for [`Conventional`], [`MGF1`] and [`NoSalt`].
    #[allow(non_camel_case_types)]
    pub trait RSA_PSSParameters<H: RSA_PSSHash>: PSSParams<H> + sealed::Sealed {
        /// The DER OBJECT IDENTIFIER of MGF1's hash.
        const MGF1_HASH_OID_DER: &'static [u8];
    }

    impl sealed::Sealed for Conventional {}
    impl<H: RSA_PSSHash + PSSHash> RSA_PSSParameters<H> for Conventional {
        const MGF1_HASH_OID_DER: &'static [u8] = H::OID_DER;
    }

    impl<M, const SALT_LEN: usize> sealed::Sealed for MGF1<M, SALT_LEN> {}
    impl<H: RSA_PSSHash, M: RSA_PSSHash, const SALT_LEN: usize> RSA_PSSParameters<H>
        for MGF1<M, SALT_LEN>
    {
        const MGF1_HASH_OID_DER: &'static [u8] = M::OID_DER;
    }

    impl<M> sealed::Sealed for NoSalt<M> {}
    impl<H: RSA_PSSHash, M: RSA_PSSHash> RSA_PSSParameters<H> for NoSalt<M> {
        const MGF1_HASH_OID_DER: &'static [u8] = M::OID_DER;
    }

    /// `MaskGenAlgorithm` with MGF1's parameters, a hash identifier (RFC 4055 Section 2.2).
    #[derive(Asn1)]
    struct MaskGenAlgorithm<'a> {
        algorithm: OID<'a>,
        hash: AlgorithmIdentifier<'a>,
    }

    /// `RSASSA-PSS-params ::= SEQUENCE { hashAlgorithm [0] HashAlgorithm DEFAULT
    /// sha1Identifier, maskGenAlgorithm [1] MaskGenAlgorithm DEFAULT mgf1SHA1Identifier,
    /// saltLength [2] INTEGER DEFAULT 20, trailerField [3] INTEGER DEFAULT 1 }` (RFC 4055
    /// Section 3.1), as read. The defaults are applied by [`Self::names`], not by the decoder,
    /// because a validator must take an encoded default too: "implementations MUST accept
    /// both the default value encoding (i.e., an absent field) and mfg1SHA1Identifier to be
    /// explicitly present", and likewise the trailer field.
    #[derive(Asn1)]
    struct RsaSsaPssParams<'a> {
        #[asn1(explicit = 0)]
        hash_algorithm: Option<AlgorithmIdentifier<'a>>,
        #[asn1(explicit = 1)]
        mask_gen_algorithm: Option<MaskGenAlgorithm<'a>>,
        #[asn1(explicit = 2)]
        salt_length: Option<Int<'a>>,
        #[asn1(explicit = 3)]
        trailer_field: Option<Int<'a>>,
    }

    /// Whether `identifier` is the hash whose DER OBJECT IDENTIFIER is `oid_der`, absent
    /// meaning SHA-1. RFC 4055 Section 2.1: "All implementations MUST accept both NULL and
    /// absent parameters as legal and equivalent encodings."
    fn is_hash(identifier: Option<&AlgorithmIdentifier<'_>>, oid_der: &[u8]) -> bool {
        match identifier {
            None => oid_der == SHA1::OID_DER,
            Some(identifier) => {
                oid_der.get(2..) == Some(identifier.algorithm.as_bytes())
                    && matches!(identifier.parameters, None | Some(AlgorithmParameters::Null(_)))
            }
        }
    }

    impl RsaSsaPssParams<'_> {
        /// The salt length, 20 when absent; `None` if it is not a length at all.
        fn salt_len(&self) -> Option<usize> {
            match &self.salt_length {
                None => Some(20),
                Some(length) => u32::try_from(length).ok().and_then(|l| usize::try_from(l).ok()),
            }
        }

        /// Whether these name the hash and MGF1 hash of `H` and `P`, and the one trailer field
        /// there is ("The value MUST be 1").
        fn names_functions<H: RSA_PSSHash, P: RSA_PSSParameters<H>>(&self) -> bool {
            let mgf1 = match &self.mask_gen_algorithm {
                None => is_hash(None, P::MGF1_HASH_OID_DER),
                Some(mgf) => {
                    mgf.algorithm == oid::ID_MGF1 && is_hash(Some(&mgf.hash), P::MGF1_HASH_OID_DER)
                }
            };
            let trailer = match &self.trailer_field {
                None => true,
                Some(field) => u32::try_from(field) == Ok(1),
            };
            is_hash(self.hash_algorithm.as_ref(), H::OID_DER) && mgf1 && trailer
        }
    }

    /// The parameters in `algorithm`, when they are `RSASSA-PSS-params`.
    fn pss_params<'a>(algorithm: &AlgorithmIdentifier<'a>) -> Option<RsaSsaPssParams<'a>> {
        match &algorithm.parameters {
            Some(AlgorithmParameters::Unknown(any)) => any.decode_as(&Config::DER).ok(),
            _ => None,
        }
    }

    /// A hash identifier's algorithm, absent meaning SHA-1 and its parameters absent or
    /// NULL; `None` for other parameters.
    fn hash_of<'a>(identifier: Option<&AlgorithmIdentifier<'a>>) -> Option<OID<'a>> {
        match identifier {
            None => Some(crate::operator::oid::ID_SHA1),
            Some(identifier) => {
                matches!(identifier.parameters, None | Some(AlgorithmParameters::Null(_)))
                    .then(|| identifier.algorithm.clone())
            }
        }
    }

    impl<'a> RsaSsaPssParams<'a> {
        /// The four fields with the defaults applied: the hash, MGF1's hash, the salt
        /// length and the trailer field. `None` for what is not MGF1 over a hash named
        /// with absent or NULL parameters.
        fn fields(&self) -> Option<(OID<'a>, OID<'a>, usize, u32)> {
            let mgf1 = match &self.mask_gen_algorithm {
                None => hash_of(None)?,
                Some(mgf) if mgf.algorithm == oid::ID_MGF1 => hash_of(Some(&mgf.hash))?,
                Some(_) => return None,
            };
            let trailer = match &self.trailer_field {
                None => 1,
                Some(field) => u32::try_from(field).ok()?,
            };
            Some((hash_of(self.hash_algorithm.as_ref())?, mgf1, self.salt_len()?, trailer))
        }
    }

    /// Whether `a` and `b` carry `RSASSA-PSS-params` that say the same, a field left to
    /// its default being the same as that default written out.
    pub(crate) fn same_pss_parameters(
        a: &AlgorithmIdentifier<'_>,
        b: &AlgorithmIdentifier<'_>,
    ) -> bool {
        match (pss_params(a).and_then(|p| p.fields()), pss_params(b).and_then(|p| p.fields())) {
            (Some(a), Some(b)) => a == b,
            _ => false,
        }
    }

    /// The most a DER `RSASSA-PSS-params` over the five hashes takes: 54 octets.
    const PARAMS_CAPACITY: usize = 64;

    /// A DER encoding assembled at compile time.
    struct ConstDer {
        bytes: [u8; PARAMS_CAPACITY],
        len: usize,
    }

    impl ConstDer {
        const fn push(mut self, octets: &[u8]) -> Self {
            let mut i = 0;
            while i < octets.len() {
                self.bytes[self.len] = octets[i];
                self.len += 1;
                i += 1;
            }
            self
        }

        /// A tag and a short-form length.
        const fn header(self, tag: u8, len: usize) -> Self {
            assert!(len < 128, "these parameters keep to short-form lengths");
            self.push(&[tag, len as u8])
        }
    }

    const fn same_octets(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        let mut i = 0;
        while i < a.len() {
            if a[i] != b[i] {
                return false;
            }
            i += 1;
        }
        true
    }

    /// The DER `RSASSA-PSS-params` a signer writes (RFC 4055 Section 3.1): each hash
    /// identifier with NULL parameters, the form Section 2.1 gives `sha256Identifier` and the
    /// rest, and a field omitted where it has its default (SHA-1, MGF1 with SHA-1, 20), the
    /// trailer field always.
    const fn pss_params_der(hash_oid: &[u8], mgf1_hash_oid: &[u8], salt_len: usize) -> ConstDer {
        const NULL: [u8; 2] = [0x05, 0x00];
        // id-mgf1, `oid::ID_MGF1` as a TLV.
        const MGF1: [u8; 11] = [0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x08];
        let sha1 = <SHA1 as AlgorithmOID>::OID_DER;
        let hash_identifier = hash_oid.len() + NULL.len();
        let mgf1_hash_identifier = mgf1_hash_oid.len() + NULL.len();
        let mask_gen_algorithm = MGF1.len() + 2 + mgf1_hash_identifier;
        // Each field as its EXPLICIT tag's content; zero for a field left out.
        let hash_field = if same_octets(hash_oid, sha1) { 0 } else { 2 + hash_identifier };
        let mgf_field = if same_octets(mgf1_hash_oid, sha1) { 0 } else { 2 + mask_gen_algorithm };
        let salt_field = if salt_len == 20 { 0 } else { 3 };
        let fields = [hash_field, mgf_field, salt_field];
        let mut content = 0;
        let mut i = 0;
        while i < fields.len() {
            if fields[i] != 0 {
                content += 2 + fields[i];
            }
            i += 1;
        }

        let mut der = ConstDer { bytes: [0; PARAMS_CAPACITY], len: 0 }.header(0x30, content);
        if hash_field != 0 {
            der = der.header(0xA0, hash_field).header(0x30, hash_identifier);
            der = der.push(hash_oid).push(&NULL);
        }
        if mgf_field != 0 {
            der = der.header(0xA1, mgf_field).header(0x30, mask_gen_algorithm).push(&MGF1);
            der = der.header(0x30, mgf1_hash_identifier).push(mgf1_hash_oid).push(&NULL);
        }
        if salt_field != 0 {
            // A salt is at most 64 octets, so its INTEGER is one octet with the top bit clear.
            assert!(salt_len < 128, "the salt length is one INTEGER octet");
            der = der.header(0xA2, salt_field).header(0x02, 1).push(&[salt_len as u8]);
        }
        der
    }

    /// The parameters of `RSASSA_PSS<_, H, P>`, encoded once per `(H, P)`.
    struct PssIdentifier<H, P>(core::marker::PhantomData<(H, P)>);

    impl<H: RSA_PSSHash, P: RSA_PSSParameters<H>> PssIdentifier<H, P> {
        const PARAMS: ConstDer = pss_params_der(H::OID_DER, P::MGF1_HASH_OID_DER, P::SALT_LEN);

        /// `id-RSASSA-PSS` with the parameters.
        fn identifier() -> AlgorithmIdentifier<'static> {
            let params: &'static ConstDer = &Self::PARAMS;
            let der = params.bytes.get(..params.len).unwrap_or(&[]);
            AlgorithmIdentifier {
                algorithm: oid::ID_RSASSA_PSS,
                // The constant is one DER value, which
                // `tests/x509_signed/x509_rsa_pss_certificates.rs` holds it to for every hash, so
                // this is always `Some`.
                parameters: Any::from_der(der).ok().map(AlgorithmParameters::Unknown),
            }
        }
    }

    /// `RSAES-OAEP-params ::= SEQUENCE { hashFunc [0] AlgorithmIdentifier DEFAULT
    /// sha1Identifier, maskGenFunc [1] AlgorithmIdentifier DEFAULT mgf1SHA1Identifier,
    /// pSourceFunc [2] AlgorithmIdentifier DEFAULT pSpecifiedEmptyIdentifier }` (RFC 4055
    /// Section 4.1), as read; the defaults are applied by [`OAEPFunctions`], a decryptor having
    /// to take an encoded default too.
    #[derive(Asn1)]
    struct RsaesOaepParams<'a> {
        #[asn1(explicit = 0)]
        hash_func: Option<AlgorithmIdentifier<'a>>,
        #[asn1(explicit = 1)]
        mask_gen_func: Option<MaskGenAlgorithm<'a>>,
        #[asn1(explicit = 2)]
        p_source_func: Option<AlgorithmIdentifier<'a>>,
    }

    /// The parameters of RSAES-OAEP over `H` and MGF1 with `M`, encoded once per `(H, M)`.
    struct OaepIdentifier<H, M>(core::marker::PhantomData<(H, M)>);

    impl<H: RSA_PSSHash, M: RSA_PSSHash> OaepIdentifier<H, M> {
        // The first two fields of `RSAES-OAEP-params` are those of `RSASSA-PSS-params`, and
        // with the salt at its default that encoding has no third: it is this one with
        // `pSourceFunc` left out, as an encryptor "MUST omit" it for the empty P.
        const PARAMS: ConstDer = pss_params_der(H::OID_DER, M::OID_DER, 20);
    }

    /// `id-RSAES-OAEP` with the parameters of `H`, MGF1 over `M` and the empty P, as an
    /// encryptor writes them (RFC 4055 Section 4.1: each field omitted at its default).
    pub(crate) fn oaep_identifier<H: RSA_PSSHash, M: RSA_PSSHash>() -> AlgorithmIdentifier<'static>
    {
        let params: &'static ConstDer = &OaepIdentifier::<H, M>::PARAMS;
        let der = params.bytes.get(..params.len).unwrap_or(&[]);
        AlgorithmIdentifier {
            algorithm: oid::ID_RSAES_OAEP,
            // One DER value, which `tests/cms_recipients/cms_rsa_oaep.rs` holds it to, so always
            // `Some`.
            parameters: Any::from_der(der).ok().map(AlgorithmParameters::Unknown),
        }
    }

    /// The functions an RSAES-OAEP identifier names. A field absent is its default (SHA-1,
    /// MGF1 with SHA-1, the empty P), which a decryptor also takes written out.
    pub(crate) struct OAEPFunctions<'a>(RsaesOaepParams<'a>);

    impl<'a> OAEPFunctions<'a> {
        /// Those of `algorithm`, or `None` if it is not `id-RSAES-OAEP` with parameters
        /// (which "MUST be present when used in the algorithm identifier associated with
        /// an encrypted value"), MGF1 as the mask generation function and the empty P.
        pub(crate) fn of(algorithm: &AlgorithmIdentifier<'a>) -> Option<Self> {
            if algorithm.algorithm != oid::ID_RSAES_OAEP {
                return None;
            }
            let Some(AlgorithmParameters::Unknown(any)) = &algorithm.parameters else {
                return None;
            };
            let params = any.decode_as::<RsaesOaepParams<'a>>(&Config::DER).ok()?;
            let mgf1 = params.mask_gen_func.as_ref().is_none_or(|m| m.algorithm == oid::ID_MGF1);
            let empty_p = match &params.p_source_func {
                None => true,
                Some(source) => {
                    let empty = match &source.parameters {
                        Some(AlgorithmParameters::Unknown(p)) => p
                            .decode_as::<crate::asn1::OctetString<'_>>(&Config::DER)
                            .is_ok_and(|p| p.as_bytes().is_empty()),
                        _ => false,
                    };
                    source.algorithm == oid::ID_P_SPECIFIED && empty
                }
            };
            (mgf1 && empty_p).then_some(OAEPFunctions(params))
        }

        /// Whether the hash is the one whose DER OBJECT IDENTIFIER is `oid_der`.
        pub(crate) fn hash_is_der(&self, oid_der: &[u8]) -> bool {
            is_hash(self.0.hash_func.as_ref(), oid_der)
        }

        /// Whether MGF1's hash is the one whose DER OBJECT IDENTIFIER is `oid_der`.
        pub(crate) fn mgf1_hash_is_der(&self, oid_der: &[u8]) -> bool {
            is_hash(self.0.mask_gen_func.as_ref().map(|mgf| &mgf.hash), oid_der)
        }
    }

    /// `id-RSASSA-PSS` with the parameters of `H` and `P`, as a key limited to them carries it.
    pub(crate) fn pss_identifier<H: RSA_PSSHash, P: RSA_PSSParameters<H>>()
    -> AlgorithmIdentifier<'static> {
        PssIdentifier::<H, P>::identifier()
    }

    /// Whether a key under `algorithm` verifies RSASSA-PSS over `H` and `P`: `id-RSASSA-PSS`
    /// with no parameters, or with parameters that name `H`, `P`'s MGF1 hash and a salt no
    /// longer than `P`'s (RFC 4055 Section 3.3).
    pub(crate) fn pss_key_allows<H: RSA_PSSHash, P: RSA_PSSParameters<H>>(
        algorithm: &AlgorithmIdentifier<'_>,
    ) -> bool {
        algorithm.algorithm == oid::ID_RSASSA_PSS
            && match &algorithm.parameters {
                None => true,
                Some(_) => pss_params(algorithm).is_some_and(|params| {
                    params.names_functions::<H, P>()
                        && params.salt_len().is_some_and(|least| least <= P::SALT_LEN)
                }),
            }
    }

    /// RSASSA-PSS over MGF1, under `id-RSASSA-PSS` with `RSASSA-PSS-params` (RFC 4055 Section
    /// 3.1), which "MUST be present when used in the algorithm identifier associated with a
    /// signature value". A verifier takes any encoding of the parameters that names this
    /// hash, MGF1 hash and salt length. The signature value is the signature, "the same
    /// length in octets as the RSA modulus n" (Section 3.2).
    impl<K, H, P, const SIG_LEN: usize> PKIXSignatureAlgorithm<SIG_LEN> for RSASSA_PSS<K, H, P>
    where
        K: RSASize<Modulus = [u8; SIG_LEN]>,
        H: RSA_PSSHash,
        P: RSA_PSSParameters<H>,
    {
        type Digest = H;
        const ALGORITHM: OID<'static> = oid::ID_RSASSA_PSS;
        const MAX_SIGNATURE_VALUE_LEN: usize = SIG_LEN;
        const VALUE_IS_SIGNATURE: bool = true;

        fn no_context<'c>() -> Self::Context<'c> {}

        fn signature_value_out(
            signature: &[u8; SIG_LEN],
            out: &mut [u8],
        ) -> Result<usize, PKIXError> {
            raw_out(signature, out)
        }

        fn signature_from_value(value: &[u8], out: &mut [u8; SIG_LEN]) -> Result<usize, PKIXError> {
            raw_from(value, out)
        }

        fn algorithm_identifier() -> AlgorithmIdentifier<'static> {
            PssIdentifier::<H, P>::identifier()
        }

        fn is_identified_by(algorithm: &AlgorithmIdentifier<'_>) -> bool {
            algorithm.algorithm == oid::ID_RSASSA_PSS
                && pss_params(algorithm).is_some_and(|params| {
                    params.names_functions::<H, P>() && params.salt_len() == Some(P::SALT_LEN)
                })
        }
    }

    /// RSASSA-PSS with SHAKE128 as the hash and, natively, as the mask, with a 32-octet salt
    /// (RFC 8692 Section 4.1.1): `id-RSASSA-PSS-SHAKE128`, whose "encoding MUST omit the
    /// parameters field".
    impl<K, const SIG_LEN: usize> PKIXSignatureAlgorithm<SIG_LEN> for RSASSA_PSS<K, SHAKE128>
    where
        K: RSASize<Modulus = [u8; SIG_LEN]>,
    {
        type Digest = SHAKE128;
        const ALGORITHM: OID<'static> = oid::ID_RSASSA_PSS_SHAKE128;
        const MAX_SIGNATURE_VALUE_LEN: usize = SIG_LEN;
        const VALUE_IS_SIGNATURE: bool = true;

        fn no_context<'c>() -> Self::Context<'c> {}

        fn signature_value_out(
            signature: &[u8; SIG_LEN],
            out: &mut [u8],
        ) -> Result<usize, PKIXError> {
            raw_out(signature, out)
        }

        fn signature_from_value(value: &[u8], out: &mut [u8; SIG_LEN]) -> Result<usize, PKIXError> {
            raw_from(value, out)
        }
    }

    /// RSASSA-PSS with SHAKE256 and a 64-octet salt (RFC 8692 Section 4.1.1):
    /// `id-RSASSA-PSS-SHAKE256`, parameters absent.
    impl<K, const SIG_LEN: usize> PKIXSignatureAlgorithm<SIG_LEN> for RSASSA_PSS<K, SHAKE256>
    where
        K: RSASize<Modulus = [u8; SIG_LEN]>,
    {
        type Digest = SHAKE256;
        const ALGORITHM: OID<'static> = oid::ID_RSASSA_PSS_SHAKE256;
        const MAX_SIGNATURE_VALUE_LEN: usize = SIG_LEN;
        const VALUE_IS_SIGNATURE: bool = true;

        fn no_context<'c>() -> Self::Context<'c> {}

        fn signature_value_out(
            signature: &[u8; SIG_LEN],
            out: &mut [u8],
        ) -> Result<usize, PKIXError> {
            raw_out(signature, out)
        }

        fn signature_from_value(value: &[u8], out: &mut [u8; SIG_LEN]) -> Result<usize, PKIXError> {
            raw_from(value, out)
        }
    }
}

#[cfg(feature = "slhdsa")]
mod slhdsa {
    use bouncycastle_core::traits::{AlgorithmOID, HashAlgParams, HashOneShot};
    use bouncycastle_digest::sha2::{SHA256, SHA512};
    use bouncycastle_digest::sha3::{SHAKE128, SHAKE256};
    use bouncycastle_pqc::slhdsa::{
        SLHDSA, SLHDSA_SHA2_128f_PK_LEN, SLHDSA_SHA2_128f_SK_LEN, SLHDSA_SHA2_128fParams,
        SLHDSA_SHA2_128s_PK_LEN, SLHDSA_SHA2_128s_SK_LEN, SLHDSA_SHA2_128sParams,
        SLHDSA_SHA2_192f_PK_LEN, SLHDSA_SHA2_192f_SK_LEN, SLHDSA_SHA2_192fParams,
        SLHDSA_SHA2_192s_PK_LEN, SLHDSA_SHA2_192s_SK_LEN, SLHDSA_SHA2_192sParams,
        SLHDSA_SHA2_256f_PK_LEN, SLHDSA_SHA2_256f_SK_LEN, SLHDSA_SHA2_256fParams,
        SLHDSA_SHA2_256s_PK_LEN, SLHDSA_SHA2_256s_SK_LEN, SLHDSA_SHA2_256sParams,
        SLHDSA_SHAKE_128f_PK_LEN, SLHDSA_SHAKE_128f_SK_LEN, SLHDSA_SHAKE_128fParams,
        SLHDSA_SHAKE_128s_PK_LEN, SLHDSA_SHAKE_128s_SK_LEN, SLHDSA_SHAKE_128sParams,
        SLHDSA_SHAKE_192f_PK_LEN, SLHDSA_SHAKE_192f_SK_LEN, SLHDSA_SHAKE_192fParams,
        SLHDSA_SHAKE_192s_PK_LEN, SLHDSA_SHAKE_192s_SK_LEN, SLHDSA_SHAKE_192sParams,
        SLHDSA_SHAKE_256f_PK_LEN, SLHDSA_SHAKE_256f_SK_LEN, SLHDSA_SHAKE_256fParams,
        SLHDSA_SHAKE_256s_PK_LEN, SLHDSA_SHAKE_256s_SK_LEN, SLHDSA_SHAKE_256sParams, SLHDSAParams,
        SignatureLen,
    };

    use super::{raw_from, raw_out, sealed};
    use crate::PKIXError;
    use crate::asn1::OID;
    use crate::operator::PKIXSignatureAlgorithm;
    use crate::x509::oid;

    /// One of the twelve SLH-DSA parameter sets, as a certificate and a CMS signer name it
    /// in the pure form (RFC 9909, RFC 9814): its identifier, which names the signature
    /// algorithm, the public key and the private key alike, and the digest a CMS signer
    /// pairs with it.
    pub trait SLHDSAParameterSet: SLHDSAParams + sealed::Sealed {
        /// The digest RFC 9814 Section 4 lists for the set, "the same hash function that is
        /// used in the SLH-DSA tree": SHA-256 or SHA-512, SHAKE128 with a 256-bit output or
        /// SHAKE256 with a 512-bit output.
        type ContentDigest: HashOneShot + HashAlgParams + AlgorithmOID;

        /// The public key's encoding, `[u8; PK_LEN]`.
        type PkEncoded;

        /// The private key's encoding, `[u8; SK_LEN]`.
        type SkEncoded;

        /// The signature, `[u8; SIG_LEN]`.
        type SigEncoded;

        /// `id-slh-dsa-*`.
        const ALGORITHM: OID<'static>;
    }

    impl sealed::Sealed for SLHDSA_SHA2_128sParams {}
    impl SLHDSAParameterSet for SLHDSA_SHA2_128sParams {
        type ContentDigest = SHA256;
        type PkEncoded = [u8; SLHDSA_SHA2_128s_PK_LEN];
        type SkEncoded = [u8; SLHDSA_SHA2_128s_SK_LEN];
        type SigEncoded = [u8; SLHDSA_SHA2_128sParams::SIG_LEN];
        const ALGORITHM: OID<'static> = oid::ID_SLH_DSA_SHA2_128S;
    }

    impl sealed::Sealed for SLHDSA_SHA2_128fParams {}
    impl SLHDSAParameterSet for SLHDSA_SHA2_128fParams {
        type ContentDigest = SHA256;
        type PkEncoded = [u8; SLHDSA_SHA2_128f_PK_LEN];
        type SkEncoded = [u8; SLHDSA_SHA2_128f_SK_LEN];
        type SigEncoded = [u8; SLHDSA_SHA2_128fParams::SIG_LEN];
        const ALGORITHM: OID<'static> = oid::ID_SLH_DSA_SHA2_128F;
    }

    impl sealed::Sealed for SLHDSA_SHA2_192sParams {}
    impl SLHDSAParameterSet for SLHDSA_SHA2_192sParams {
        type ContentDigest = SHA512;
        type PkEncoded = [u8; SLHDSA_SHA2_192s_PK_LEN];
        type SkEncoded = [u8; SLHDSA_SHA2_192s_SK_LEN];
        type SigEncoded = [u8; SLHDSA_SHA2_192sParams::SIG_LEN];
        const ALGORITHM: OID<'static> = oid::ID_SLH_DSA_SHA2_192S;
    }

    impl sealed::Sealed for SLHDSA_SHA2_192fParams {}
    impl SLHDSAParameterSet for SLHDSA_SHA2_192fParams {
        type ContentDigest = SHA512;
        type PkEncoded = [u8; SLHDSA_SHA2_192f_PK_LEN];
        type SkEncoded = [u8; SLHDSA_SHA2_192f_SK_LEN];
        type SigEncoded = [u8; SLHDSA_SHA2_192fParams::SIG_LEN];
        const ALGORITHM: OID<'static> = oid::ID_SLH_DSA_SHA2_192F;
    }

    impl sealed::Sealed for SLHDSA_SHA2_256sParams {}
    impl SLHDSAParameterSet for SLHDSA_SHA2_256sParams {
        type ContentDigest = SHA512;
        type PkEncoded = [u8; SLHDSA_SHA2_256s_PK_LEN];
        type SkEncoded = [u8; SLHDSA_SHA2_256s_SK_LEN];
        type SigEncoded = [u8; SLHDSA_SHA2_256sParams::SIG_LEN];
        const ALGORITHM: OID<'static> = oid::ID_SLH_DSA_SHA2_256S;
    }

    impl sealed::Sealed for SLHDSA_SHA2_256fParams {}
    impl SLHDSAParameterSet for SLHDSA_SHA2_256fParams {
        type ContentDigest = SHA512;
        type PkEncoded = [u8; SLHDSA_SHA2_256f_PK_LEN];
        type SkEncoded = [u8; SLHDSA_SHA2_256f_SK_LEN];
        type SigEncoded = [u8; SLHDSA_SHA2_256fParams::SIG_LEN];
        const ALGORITHM: OID<'static> = oid::ID_SLH_DSA_SHA2_256F;
    }

    impl sealed::Sealed for SLHDSA_SHAKE_128sParams {}
    impl SLHDSAParameterSet for SLHDSA_SHAKE_128sParams {
        type ContentDigest = SHAKE128;
        type PkEncoded = [u8; SLHDSA_SHAKE_128s_PK_LEN];
        type SkEncoded = [u8; SLHDSA_SHAKE_128s_SK_LEN];
        type SigEncoded = [u8; SLHDSA_SHAKE_128sParams::SIG_LEN];
        const ALGORITHM: OID<'static> = oid::ID_SLH_DSA_SHAKE_128S;
    }

    impl sealed::Sealed for SLHDSA_SHAKE_128fParams {}
    impl SLHDSAParameterSet for SLHDSA_SHAKE_128fParams {
        type ContentDigest = SHAKE128;
        type PkEncoded = [u8; SLHDSA_SHAKE_128f_PK_LEN];
        type SkEncoded = [u8; SLHDSA_SHAKE_128f_SK_LEN];
        type SigEncoded = [u8; SLHDSA_SHAKE_128fParams::SIG_LEN];
        const ALGORITHM: OID<'static> = oid::ID_SLH_DSA_SHAKE_128F;
    }

    impl sealed::Sealed for SLHDSA_SHAKE_192sParams {}
    impl SLHDSAParameterSet for SLHDSA_SHAKE_192sParams {
        type ContentDigest = SHAKE256;
        type PkEncoded = [u8; SLHDSA_SHAKE_192s_PK_LEN];
        type SkEncoded = [u8; SLHDSA_SHAKE_192s_SK_LEN];
        type SigEncoded = [u8; SLHDSA_SHAKE_192sParams::SIG_LEN];
        const ALGORITHM: OID<'static> = oid::ID_SLH_DSA_SHAKE_192S;
    }

    impl sealed::Sealed for SLHDSA_SHAKE_192fParams {}
    impl SLHDSAParameterSet for SLHDSA_SHAKE_192fParams {
        type ContentDigest = SHAKE256;
        type PkEncoded = [u8; SLHDSA_SHAKE_192f_PK_LEN];
        type SkEncoded = [u8; SLHDSA_SHAKE_192f_SK_LEN];
        type SigEncoded = [u8; SLHDSA_SHAKE_192fParams::SIG_LEN];
        const ALGORITHM: OID<'static> = oid::ID_SLH_DSA_SHAKE_192F;
    }

    impl sealed::Sealed for SLHDSA_SHAKE_256sParams {}
    impl SLHDSAParameterSet for SLHDSA_SHAKE_256sParams {
        type ContentDigest = SHAKE256;
        type PkEncoded = [u8; SLHDSA_SHAKE_256s_PK_LEN];
        type SkEncoded = [u8; SLHDSA_SHAKE_256s_SK_LEN];
        type SigEncoded = [u8; SLHDSA_SHAKE_256sParams::SIG_LEN];
        const ALGORITHM: OID<'static> = oid::ID_SLH_DSA_SHAKE_256S;
    }

    impl sealed::Sealed for SLHDSA_SHAKE_256fParams {}
    impl SLHDSAParameterSet for SLHDSA_SHAKE_256fParams {
        type ContentDigest = SHAKE256;
        type PkEncoded = [u8; SLHDSA_SHAKE_256f_PK_LEN];
        type SkEncoded = [u8; SLHDSA_SHAKE_256f_SK_LEN];
        type SigEncoded = [u8; SLHDSA_SHAKE_256fParams::SIG_LEN];
        const ALGORITHM: OID<'static> = oid::ID_SLH_DSA_SHAKE_256F;
    }

    /// The parameter set's identifier with no parameters (RFC 9909 Section 4: "When used to
    /// identify signature algorithms, the parameters MUST be absent"), the value the raw
    /// signature, "R || SIG_FORS || SIG_HT", and the context empty (Section 1: "This document
    /// only specifies the use of the empty context string").
    impl<P, const SIG_LEN: usize> PKIXSignatureAlgorithm<SIG_LEN> for SLHDSA<P>
    where
        P: SLHDSAParameterSet + SignatureLen<SIG_LEN>,
    {
        type Digest = P::ContentDigest;
        const ALGORITHM: OID<'static> = P::ALGORITHM;
        const MAX_SIGNATURE_VALUE_LEN: usize = SIG_LEN;

        fn no_context<'c>() -> Self::Context<'c> {
            &[]
        }

        fn signature_value_out(
            signature: &[u8; SIG_LEN],
            out: &mut [u8],
        ) -> Result<usize, PKIXError> {
            raw_out(signature, out)
        }

        fn signature_from_value(value: &[u8], out: &mut [u8; SIG_LEN]) -> Result<usize, PKIXError> {
            raw_from(value, out)
        }
    }
}

/// Composite ML-DSA (RFC 10073): its 18 algorithms' identifiers, and how RFC 10073 Section 4
/// writes their traditional components' keys, which `bouncycastle-hybrid` holds in those
/// algorithms' own encodings.
#[cfg(feature = "mldsa_composite")]
mod mldsa_composite {
    use bouncycastle_hybrid::mldsa_composite::{
        CompositeMLDSA, MLDSA44_ECDSA_P256_SHA256, MLDSA44_Ed25519_SHA512,
        MLDSA44_RSA2048_PKCS15_SHA256, MLDSA44_RSA2048_PSS_SHA256, MLDSA65_ECDSA_P256_SHA512,
        MLDSA65_ECDSA_P384_SHA512, MLDSA65_ECDSA_brainpoolP256r1_SHA512, MLDSA65_Ed25519_SHA512,
        MLDSA65_RSA3072_PKCS15_SHA512, MLDSA65_RSA3072_PSS_SHA512, MLDSA65_RSA4096_PKCS15_SHA512,
        MLDSA65_RSA4096_PSS_SHA512, MLDSA87_ECDSA_P384_SHA512, MLDSA87_ECDSA_P521_SHA512,
        MLDSA87_ECDSA_brainpoolP384r1_SHA512, MLDSA87_Ed448_SHAKE256, MLDSA87_RSA3072_PSS_SHA512,
        MLDSA87_RSA4096_PSS_SHA512,
    };

    use bouncycastle_core::traits::{AlgorithmOID, HashAlgParams, HashOneShot};
    use bouncycastle_digest::sha2::{SHA256, SHA512};
    use bouncycastle_digest::sha3::SHAKE256;
    use bouncycastle_hybrid::mldsa_composite::CompositeMaxSignatureLen;

    use super::sealed;
    use crate::PKIXError;
    use crate::asn1::OID;
    use crate::operator::PKIXVariableLengthSignatureAlgorithm;
    use crate::x509::oid;

    /// How RFC 10073 Section 4 writes a traditional component's public key, from and to the
    /// raw encoding of its own crate: an `RSAPublicKey` for RSA, the uncompressed point for
    /// ECDSA, RFC 8032's encoding for EdDSA. Implemented for the five traditional algorithms
    /// in [`crate::x509::algorithms`].
    pub trait TradPublicKeyEncoding {
        /// The longest public key in Section 4's encoding.
        const RFC_PK_MAX_LEN: usize;

        /// The key whose raw encoding is `raw` in Section 4's encoding into the front of
        /// `out`, and its length.
        ///
        /// # Errors
        /// [`PKIXError::ASN1`] if `out` is too short, and the key's decoding error if `raw` is
        /// not one.
        fn public_key_out(raw: &[u8], out: &mut [u8]) -> Result<usize, PKIXError>;

        /// The raw encoding into `raw` of the key whose Section 4 encoding is `rfc`.
        ///
        /// # Errors
        /// [`PKIXError::ASN1`] or [`PKIXError::Signature`] if `rfc` is not a key's encoding.
        fn public_key_raw(rfc: &[u8], raw: &mut [u8]) -> Result<(), PKIXError>;
    }

    /// How RFC 10073 Section 4 writes a traditional component's private key, from and to the
    /// raw encoding of its own crate: an `RSAPrivateKey` for RSA, an `ECPrivateKey` with the
    /// curve and no public key for ECDSA, the raw key for EdDSA. Implemented for the five
    /// traditional algorithms in [`crate::pkcs::algorithms`].
    pub trait TradPrivateKeyEncoding {
        /// The longest private key in Section 4's encoding.
        const RFC_SK_MAX_LEN: usize;
        /// The working space [`private_key_out`](Self::private_key_out) takes beside its
        /// output.
        const WORK_LEN: usize;

        /// The key whose raw encoding is `raw` in Section 4's encoding into the front of
        /// `out`, and its length; `work`, [`WORK_LEN`](Self::WORK_LEN) octets of zero, holds
        /// what the key is made of afterwards, for the caller to clear.
        ///
        /// # Errors
        /// [`PKIXError::ASN1`] if `out` or `work` is too short, and the key's decoding error
        /// if `raw` is not one.
        fn private_key_out(raw: &[u8], out: &mut [u8], work: &mut [u8])
        -> Result<usize, PKIXError>;

        /// The raw encoding into `raw` of the key whose Section 4 encoding is `rfc`.
        ///
        /// # Errors
        /// [`PKIXError::ASN1`] or [`PKIXError::Signature`] if `rfc` is not a key's encoding.
        fn private_key_raw(rfc: &[u8], raw: &mut [u8]) -> Result<(), PKIXError>;
    }

    /// One of the 18 Composite ML-DSA algorithms of RFC 10073 Section 6, whose identifier
    /// names both the signature algorithm and the public key, its parameters absent (RFC
    /// 10082 Section 2: they "MUST be absent").
    ///
    /// Each is a [`PKIXVariableLengthSignatureAlgorithm`] at its `SIG_MAX_LEN`, so that a
    /// composite key signs and verifies certificates and CMS signed-data (RFC 10082) through
    /// [`VariableLengthKeySigner`](crate::operator::VariableLengthKeySigner) and
    /// [`VariableLengthKeyVerifierProvider`](crate::operator::VariableLengthKeyVerifierProvider),
    /// with the empty context (RFC 10082 Section 3.3: "the context string is set to the empty
    /// string").
    ///
    /// ```
    /// use bouncycastle_core::traits::{KeyPairGenerator, PublicKey};
    /// use bouncycastle_digest::sha2::SHA512;
    /// use bouncycastle_hybrid::mldsa_composite::{
    ///     CompositeMLDSA, CompositeMLDSAPrivateKey, CompositeMLDSAPublicKey,
    ///     MLDSA65_ECDSA_P256_SHA512,
    /// };
    /// use bouncycastle_pkix::asn1::OctetString;
    /// use bouncycastle_pkix::cms::{ContentInfo, SignerIdentifier, oid, sign_data_out};
    /// use bouncycastle_pkix::operator::{VariableLengthKeySigner, VariableLengthKeyVerifierProvider};
    /// use bouncycastle_rng::DefaultRNG;
    ///
    /// type A = MLDSA65_ECDSA_P256_SHA512;
    /// let mut rng = DefaultRNG::default();
    /// let (pk, sk) = CompositeMLDSAPrivateKey::<A>::generate(&mut rng)?;
    /// let content = b"the content";
    ///
    /// let sid = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(&[0x5A; 20]));
    /// let signer = VariableLengthKeySigner::<A, _, { A::SIG_MAX_LEN }>::new(&sk, &mut rng)?;
    /// // The message, its SignerInfo again and the longest signature value.
    /// let mut message = [0u8; 3 * A::SIG_MAX_LEN + 2048];
    /// let len = sign_data_out(content, &sid, None, signer, &mut message)?;
    ///
    /// let info = ContentInfo::from_ber(&message[..len], &mut [])?;
    /// let signed = info.signed_data()?;
    /// let signer_info = signed.signers().next().expect("one signer")?;
    /// let provider = VariableLengthKeyVerifierProvider::<A, _, { A::SIG_MAX_LEN }>::new(&pk);
    /// // SHA-512, the algorithm's pre-hash, is its content digest (RFC 10082 Table 1).
    /// signer_info.verify::<SHA512, _>(&oid::ID_DATA, content, &provider)?;
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    ///
    /// A signer's signed attributes carry the CMS algorithm protection attribute (RFC 6211),
    /// as every signer's here do, which RFC 10082 Section 5 has "SHOULD be included in
    /// signed attributes".
    pub trait CompositeMLDSAAlgorithm:
        CompositeMLDSA<Traditional: TradPublicKeyEncoding + TradPrivateKeyEncoding> + sealed::Sealed
    {
        /// The algorithm's identifier.
        const ALGORITHM: OID<'static>;
        /// The digest a CMS signer names and computes over the content: the algorithm's
        /// pre-hash function, as RFC 10082 Section 3.4 and Table 1 require, SHA-256, SHA-512,
        /// or SHAKE256 at its 64-octet output ("the digest length MUST be 64 bytes").
        type ContentDigest: HashOneShot + HashAlgParams + AlgorithmOID;
        /// `[u8; PK_LEN]` at the algorithm's public key length, `CompositeMLDSA::PK_LEN`, for
        /// what is written over both of a key's lengths.
        type PublicKeyBytes;
        /// `[u8; SK_LEN]` at the algorithm's private key length, `CompositeMLDSA::SK_LEN`.
        type PrivateKeyBytes;
    }

    impl sealed::Sealed for MLDSA44_RSA2048_PSS_SHA256 {}
    impl CompositeMLDSAAlgorithm for MLDSA44_RSA2048_PSS_SHA256 {
        type ContentDigest = SHA256;
        const ALGORITHM: OID<'static> = oid::ID_MLDSA44_RSA2048_PSS_SHA256;
        type PublicKeyBytes = [u8; <MLDSA44_RSA2048_PSS_SHA256 as CompositeMLDSA>::PK_LEN];
        type PrivateKeyBytes = [u8; <MLDSA44_RSA2048_PSS_SHA256 as CompositeMLDSA>::SK_LEN];
    }

    impl sealed::Sealed for MLDSA44_RSA2048_PKCS15_SHA256 {}
    impl CompositeMLDSAAlgorithm for MLDSA44_RSA2048_PKCS15_SHA256 {
        type ContentDigest = SHA256;
        const ALGORITHM: OID<'static> = oid::ID_MLDSA44_RSA2048_PKCS15_SHA256;
        type PublicKeyBytes = [u8; <MLDSA44_RSA2048_PKCS15_SHA256 as CompositeMLDSA>::PK_LEN];
        type PrivateKeyBytes = [u8; <MLDSA44_RSA2048_PKCS15_SHA256 as CompositeMLDSA>::SK_LEN];
    }

    impl sealed::Sealed for MLDSA44_Ed25519_SHA512 {}
    impl CompositeMLDSAAlgorithm for MLDSA44_Ed25519_SHA512 {
        type ContentDigest = SHA512;
        const ALGORITHM: OID<'static> = oid::ID_MLDSA44_ED25519_SHA512;
        type PublicKeyBytes = [u8; <MLDSA44_Ed25519_SHA512 as CompositeMLDSA>::PK_LEN];
        type PrivateKeyBytes = [u8; <MLDSA44_Ed25519_SHA512 as CompositeMLDSA>::SK_LEN];
    }

    impl sealed::Sealed for MLDSA44_ECDSA_P256_SHA256 {}
    impl CompositeMLDSAAlgorithm for MLDSA44_ECDSA_P256_SHA256 {
        type ContentDigest = SHA256;
        const ALGORITHM: OID<'static> = oid::ID_MLDSA44_ECDSA_P256_SHA256;
        type PublicKeyBytes = [u8; <MLDSA44_ECDSA_P256_SHA256 as CompositeMLDSA>::PK_LEN];
        type PrivateKeyBytes = [u8; <MLDSA44_ECDSA_P256_SHA256 as CompositeMLDSA>::SK_LEN];
    }

    impl sealed::Sealed for MLDSA65_RSA3072_PSS_SHA512 {}
    impl CompositeMLDSAAlgorithm for MLDSA65_RSA3072_PSS_SHA512 {
        type ContentDigest = SHA512;
        const ALGORITHM: OID<'static> = oid::ID_MLDSA65_RSA3072_PSS_SHA512;
        type PublicKeyBytes = [u8; <MLDSA65_RSA3072_PSS_SHA512 as CompositeMLDSA>::PK_LEN];
        type PrivateKeyBytes = [u8; <MLDSA65_RSA3072_PSS_SHA512 as CompositeMLDSA>::SK_LEN];
    }

    impl sealed::Sealed for MLDSA65_RSA3072_PKCS15_SHA512 {}
    impl CompositeMLDSAAlgorithm for MLDSA65_RSA3072_PKCS15_SHA512 {
        type ContentDigest = SHA512;
        const ALGORITHM: OID<'static> = oid::ID_MLDSA65_RSA3072_PKCS15_SHA512;
        type PublicKeyBytes = [u8; <MLDSA65_RSA3072_PKCS15_SHA512 as CompositeMLDSA>::PK_LEN];
        type PrivateKeyBytes = [u8; <MLDSA65_RSA3072_PKCS15_SHA512 as CompositeMLDSA>::SK_LEN];
    }

    impl sealed::Sealed for MLDSA65_RSA4096_PSS_SHA512 {}
    impl CompositeMLDSAAlgorithm for MLDSA65_RSA4096_PSS_SHA512 {
        type ContentDigest = SHA512;
        const ALGORITHM: OID<'static> = oid::ID_MLDSA65_RSA4096_PSS_SHA512;
        type PublicKeyBytes = [u8; <MLDSA65_RSA4096_PSS_SHA512 as CompositeMLDSA>::PK_LEN];
        type PrivateKeyBytes = [u8; <MLDSA65_RSA4096_PSS_SHA512 as CompositeMLDSA>::SK_LEN];
    }

    impl sealed::Sealed for MLDSA65_RSA4096_PKCS15_SHA512 {}
    impl CompositeMLDSAAlgorithm for MLDSA65_RSA4096_PKCS15_SHA512 {
        type ContentDigest = SHA512;
        const ALGORITHM: OID<'static> = oid::ID_MLDSA65_RSA4096_PKCS15_SHA512;
        type PublicKeyBytes = [u8; <MLDSA65_RSA4096_PKCS15_SHA512 as CompositeMLDSA>::PK_LEN];
        type PrivateKeyBytes = [u8; <MLDSA65_RSA4096_PKCS15_SHA512 as CompositeMLDSA>::SK_LEN];
    }

    impl sealed::Sealed for MLDSA65_ECDSA_P256_SHA512 {}
    impl CompositeMLDSAAlgorithm for MLDSA65_ECDSA_P256_SHA512 {
        type ContentDigest = SHA512;
        const ALGORITHM: OID<'static> = oid::ID_MLDSA65_ECDSA_P256_SHA512;
        type PublicKeyBytes = [u8; <MLDSA65_ECDSA_P256_SHA512 as CompositeMLDSA>::PK_LEN];
        type PrivateKeyBytes = [u8; <MLDSA65_ECDSA_P256_SHA512 as CompositeMLDSA>::SK_LEN];
    }

    impl sealed::Sealed for MLDSA65_ECDSA_P384_SHA512 {}
    impl CompositeMLDSAAlgorithm for MLDSA65_ECDSA_P384_SHA512 {
        type ContentDigest = SHA512;
        const ALGORITHM: OID<'static> = oid::ID_MLDSA65_ECDSA_P384_SHA512;
        type PublicKeyBytes = [u8; <MLDSA65_ECDSA_P384_SHA512 as CompositeMLDSA>::PK_LEN];
        type PrivateKeyBytes = [u8; <MLDSA65_ECDSA_P384_SHA512 as CompositeMLDSA>::SK_LEN];
    }

    impl sealed::Sealed for MLDSA65_ECDSA_brainpoolP256r1_SHA512 {}
    impl CompositeMLDSAAlgorithm for MLDSA65_ECDSA_brainpoolP256r1_SHA512 {
        type ContentDigest = SHA512;
        const ALGORITHM: OID<'static> = oid::ID_MLDSA65_ECDSA_BRAINPOOLP256R1_SHA512;
        type PublicKeyBytes =
            [u8; <MLDSA65_ECDSA_brainpoolP256r1_SHA512 as CompositeMLDSA>::PK_LEN];
        type PrivateKeyBytes =
            [u8; <MLDSA65_ECDSA_brainpoolP256r1_SHA512 as CompositeMLDSA>::SK_LEN];
    }

    impl sealed::Sealed for MLDSA65_Ed25519_SHA512 {}
    impl CompositeMLDSAAlgorithm for MLDSA65_Ed25519_SHA512 {
        type ContentDigest = SHA512;
        const ALGORITHM: OID<'static> = oid::ID_MLDSA65_ED25519_SHA512;
        type PublicKeyBytes = [u8; <MLDSA65_Ed25519_SHA512 as CompositeMLDSA>::PK_LEN];
        type PrivateKeyBytes = [u8; <MLDSA65_Ed25519_SHA512 as CompositeMLDSA>::SK_LEN];
    }

    impl sealed::Sealed for MLDSA87_ECDSA_P384_SHA512 {}
    impl CompositeMLDSAAlgorithm for MLDSA87_ECDSA_P384_SHA512 {
        type ContentDigest = SHA512;
        const ALGORITHM: OID<'static> = oid::ID_MLDSA87_ECDSA_P384_SHA512;
        type PublicKeyBytes = [u8; <MLDSA87_ECDSA_P384_SHA512 as CompositeMLDSA>::PK_LEN];
        type PrivateKeyBytes = [u8; <MLDSA87_ECDSA_P384_SHA512 as CompositeMLDSA>::SK_LEN];
    }

    impl sealed::Sealed for MLDSA87_ECDSA_brainpoolP384r1_SHA512 {}
    impl CompositeMLDSAAlgorithm for MLDSA87_ECDSA_brainpoolP384r1_SHA512 {
        type ContentDigest = SHA512;
        const ALGORITHM: OID<'static> = oid::ID_MLDSA87_ECDSA_BRAINPOOLP384R1_SHA512;
        type PublicKeyBytes =
            [u8; <MLDSA87_ECDSA_brainpoolP384r1_SHA512 as CompositeMLDSA>::PK_LEN];
        type PrivateKeyBytes =
            [u8; <MLDSA87_ECDSA_brainpoolP384r1_SHA512 as CompositeMLDSA>::SK_LEN];
    }

    impl sealed::Sealed for MLDSA87_Ed448_SHAKE256 {}
    impl CompositeMLDSAAlgorithm for MLDSA87_Ed448_SHAKE256 {
        type ContentDigest = SHAKE256;
        const ALGORITHM: OID<'static> = oid::ID_MLDSA87_ED448_SHAKE256;
        type PublicKeyBytes = [u8; <MLDSA87_Ed448_SHAKE256 as CompositeMLDSA>::PK_LEN];
        type PrivateKeyBytes = [u8; <MLDSA87_Ed448_SHAKE256 as CompositeMLDSA>::SK_LEN];
    }

    impl sealed::Sealed for MLDSA87_RSA3072_PSS_SHA512 {}
    impl CompositeMLDSAAlgorithm for MLDSA87_RSA3072_PSS_SHA512 {
        type ContentDigest = SHA512;
        const ALGORITHM: OID<'static> = oid::ID_MLDSA87_RSA3072_PSS_SHA512;
        type PublicKeyBytes = [u8; <MLDSA87_RSA3072_PSS_SHA512 as CompositeMLDSA>::PK_LEN];
        type PrivateKeyBytes = [u8; <MLDSA87_RSA3072_PSS_SHA512 as CompositeMLDSA>::SK_LEN];
    }

    impl sealed::Sealed for MLDSA87_RSA4096_PSS_SHA512 {}
    impl CompositeMLDSAAlgorithm for MLDSA87_RSA4096_PSS_SHA512 {
        type ContentDigest = SHA512;
        const ALGORITHM: OID<'static> = oid::ID_MLDSA87_RSA4096_PSS_SHA512;
        type PublicKeyBytes = [u8; <MLDSA87_RSA4096_PSS_SHA512 as CompositeMLDSA>::PK_LEN];
        type PrivateKeyBytes = [u8; <MLDSA87_RSA4096_PSS_SHA512 as CompositeMLDSA>::SK_LEN];
    }

    impl sealed::Sealed for MLDSA87_ECDSA_P521_SHA512 {}
    impl CompositeMLDSAAlgorithm for MLDSA87_ECDSA_P521_SHA512 {
        type ContentDigest = SHA512;
        const ALGORITHM: OID<'static> = oid::ID_MLDSA87_ECDSA_P521_SHA512;
        type PublicKeyBytes = [u8; <MLDSA87_ECDSA_P521_SHA512 as CompositeMLDSA>::PK_LEN];
        type PrivateKeyBytes = [u8; <MLDSA87_ECDSA_P521_SHA512 as CompositeMLDSA>::SK_LEN];
    }

    /// RFC 10082 Section 3: the signature over the content or over the DER signed attributes,
    /// made with the empty context, under the algorithm's identifier with its parameters
    /// absent, and the content digest [`CompositeMLDSAAlgorithm::ContentDigest`].
    impl<A, const MAX_SIG_LEN: usize> PKIXVariableLengthSignatureAlgorithm<MAX_SIG_LEN> for A
    where
        A: CompositeMLDSAAlgorithm + CompositeMaxSignatureLen<MAX_SIG_LEN>,
    {
        type Digest = A::ContentDigest;
        const ALGORITHM: OID<'static> = <A as CompositeMLDSAAlgorithm>::ALGORITHM;

        fn no_context<'c>() -> Self::Context<'c> {
            &[]
        }
    }
}
