//! The `SubjectPublicKeyInfo` forms of the public keys of the workspace's signature
//! algorithms: EC keys on the seven curves (feature `ecdsa`), ML-DSA keys (feature `mldsa`)
//! and RSA keys, under `rsaEncryption` or `id-RSASSA-PSS` (feature `rsa`). The algorithms'
//! identifiers are bound in [`crate::operator::algorithms`].

use crate::PkixError;
use crate::x509::certificate::SubjectPublicKeyInfo;

/// A public key type that can be read out of a `SubjectPublicKeyInfo`: the algorithm
/// identifier and its parameters must be the key type's, and the BIT STRING its encoding.
/// [`SubjectPublicKeyInfo::public_key`] is the call.
///
/// Implemented for the ML-DSA keys (feature `mldsa`), `ECDSAPublicKey<C, H>` on a
/// [`NamedCurve`] (feature `ecdsa`; the hash is the caller's choice, a
/// `SubjectPublicKeyInfo` naming none) and the RSA keys (feature `rsa`): a PKCS #1 v1.5
/// key from `rsaEncryption`, an RSASSA-PSS key from that or from `id-RSASSA-PSS` with
/// parameters that allow it, as [`rsa_pss_public_key_from_spki`] describes.
pub trait SubjectPublicKey: Sized {
    /// A length of `scratch` that serves [`to_spki`](Self::to_spki) for every key of the
    /// type: `[0u8; MLDSA65PublicKey::SPKI_SCRATCH_LEN]`.
    const SPKI_SCRATCH_LEN: usize;

    /// The key in `spki`.
    ///
    /// # Errors
    /// [`PkixError::AlgorithmMismatch`] if the algorithm or its parameters are not this key
    /// type's, [`PkixError::Signature`] if the BIT STRING has unused bits, and the key
    /// type's decoding error if the octets are not a valid key.
    fn from_spki(spki: &SubjectPublicKeyInfo<'_>) -> Result<Self, PkixError>;

    /// The key as a `SubjectPublicKeyInfo`, its encoding written into `scratch` and borrowed
    /// from it: `CertificateBuilder::self_signed(serial, name, validity,
    /// pk.to_spki(&mut scratch)?)`.
    ///
    /// # Errors
    /// [`PkixError::Asn1`] with
    /// [`ErrorKind::InsufficientSize`](bouncycastle_pkix::asn1::ErrorKind::InsufficientSize) if
    /// `scratch` is shorter than the key's encoding.
    fn to_spki<'s>(&self, scratch: &'s mut [u8]) -> Result<SubjectPublicKeyInfo<'s>, PkixError>;

    /// [`to_spki`](Self::to_spki) into a `Vec` that is lengthened to what the key needs:
    /// an empty one will do. What it held is overwritten.
    ///
    /// # Errors
    /// As [`to_spki`](Self::to_spki), less the scratch's.
    #[cfg(feature = "alloc")]
    fn to_spki_vec_backed<'s>(
        &self,
        scratch: &'s mut alloc::vec::Vec<u8>,
    ) -> Result<SubjectPublicKeyInfo<'s>, PkixError> {
        if scratch.len() < Self::SPKI_SCRATCH_LEN {
            scratch.resize(Self::SPKI_SCRATCH_LEN, 0);
        }
        self.to_spki(scratch)
    }
}

/// The key's encoding at the front of `scratch`.
#[cfg(any(feature = "ecdsa", feature = "mldsa", feature = "mlkem"))]
fn encoded_into<'s, K, const PK_LEN: usize>(
    key: &K,
    scratch: &'s mut [u8],
) -> Result<&'s [u8], PkixError>
where
    K: bouncycastle_core::traits::PublicKey<PK_LEN>,
{
    let Some(out) = scratch.first_chunk_mut::<PK_LEN>() else {
        let kind = crate::asn1::ErrorKind::InsufficientSize { required: PK_LEN };
        return Err(crate::asn1::Error::new(kind, 0).into());
    };
    key.encode_out(out);
    Ok(out)
}

/// The key octets of `spki`, which a key in whole octets has no unused bits after.
#[cfg(any(feature = "ecdsa", feature = "mldsa", feature = "mlkem"))]
fn key_octets<'a>(spki: &SubjectPublicKeyInfo<'a>) -> Result<&'a [u8], PkixError> {
    if spki.subject_public_key.unused_bits() != 0 {
        return Err(PkixError::Signature(
            bouncycastle_core::errors::SignatureError::DecodingError(
                "the key BIT STRING has unused bits",
            ),
        ));
    }
    Ok(spki.subject_public_key.data())
}

#[cfg(feature = "ecdsa")]
pub use self::ecdsa::{NamedCurve, ec_subject_public_key_info};
#[cfg(feature = "mldsa")]
pub use self::mldsa::ml_dsa_subject_public_key_info;
#[cfg(feature = "mlkem")]
pub use self::mlkem::{MlKem, ml_kem_subject_public_key_info};
#[cfg(feature = "rsa")]
pub use self::rsa::{
    rsa_pss_public_key_from_spki, rsa_pss_subject_public_key_info, rsa_public_components_from_spki,
    rsa_public_key_out, rsa_subject_public_key_info,
};

#[cfg(feature = "ecdsa")]
mod ecdsa {
    use bouncycastle_core::traits::PublicKey;
    use bouncycastle_ec::curve::Curve;
    use bouncycastle_ec::eccdh::ECCDHPublicKey;
    use bouncycastle_ec::ecdsa::{ECDSACurve, ECDSAHash, ECDSAPublicKey};
    use bouncycastle_ec::{Bp256r1, Bp384r1, Bp512r1, P256, P384, P521, Secp256K1};

    use crate::PkixError;
    use crate::asn1::{BitString, Oid};
    use crate::x509::algorithms::{SubjectPublicKey, encoded_into, key_octets};
    use crate::x509::certificate::{
        AlgorithmIdentifier, AlgorithmParameters, SubjectPublicKeyInfo,
    };
    use crate::x509::oid;

    mod sealed {
        pub trait Sealed {}
    }

    /// A curve with a `namedCurve` identifier for an EC public key's parameters (RFC 5480
    /// Section 2.1.1.1 for the NIST curves, RFC 5639 Section 4.1 for brainpool, SEC 2 v2
    /// Appendix A.2.1 for secp256k1).
    pub trait NamedCurve: Curve + sealed::Sealed {
        /// The curve's identifier.
        const OID: Oid<'static>;
    }

    impl sealed::Sealed for P256 {}
    impl NamedCurve for P256 {
        const OID: Oid<'static> = oid::SECP256R1;
    }

    impl sealed::Sealed for P384 {}
    impl NamedCurve for P384 {
        const OID: Oid<'static> = oid::SECP384R1;
    }

    impl sealed::Sealed for P521 {}
    impl NamedCurve for P521 {
        const OID: Oid<'static> = oid::SECP521R1;
    }

    impl sealed::Sealed for Secp256K1 {}
    impl NamedCurve for Secp256K1 {
        const OID: Oid<'static> = oid::SECP256K1;
    }

    impl sealed::Sealed for Bp256r1 {}
    impl NamedCurve for Bp256r1 {
        const OID: Oid<'static> = oid::BRAINPOOL_P256R1;
    }

    impl sealed::Sealed for Bp384r1 {}
    impl NamedCurve for Bp384r1 {
        const OID: Oid<'static> = oid::BRAINPOOL_P384R1;
    }

    impl sealed::Sealed for Bp512r1 {}
    impl NamedCurve for Bp512r1 {
        const OID: Oid<'static> = oid::BRAINPOOL_P512R1;
    }

    /// The `SubjectPublicKeyInfo` of an EC public key on `C`: `id-ecPublicKey` with the
    /// `namedCurve` as its parameters, and `point`, the key's SEC 1 encoding (what
    /// `ECDSAPublicKey::encode` gives, uncompressed), as the key (RFC 5480 Sections 2.1.1
    /// and 2.2).
    ///
    /// # Errors
    /// [`PkixError::Asn1`] if `point` is empty.
    pub fn ec_subject_public_key_info<C: NamedCurve>(
        point: &[u8],
    ) -> Result<SubjectPublicKeyInfo<'_>, PkixError> {
        Ok(SubjectPublicKeyInfo {
            algorithm: AlgorithmIdentifier {
                algorithm: oid::ID_EC_PUBLIC_KEY,
                parameters: Some(AlgorithmParameters::Oid(C::OID)),
            },
            subject_public_key: BitString::new(0, point)?,
        })
    }

    /// `id-ecPublicKey` with `C` as the `namedCurve` (RFC 5480 Section 2.1.1: "implicitCurve
    /// and specifiedCurve MUST NOT be used in PKIX"), and the key a SEC 1 point on it.
    impl<C, H, const PK_LEN: usize> SubjectPublicKey for ECDSAPublicKey<C, H>
    where
        C: NamedCurve + ECDSACurve + Curve<PkUncompressed = [u8; PK_LEN]>,
        H: ECDSAHash,
    {
        const SPKI_SCRATCH_LEN: usize = PK_LEN;

        fn from_spki(spki: &SubjectPublicKeyInfo<'_>) -> Result<Self, PkixError> {
            let on_curve = spki.algorithm.algorithm == oid::ID_EC_PUBLIC_KEY
                && matches!(&spki.algorithm.parameters, Some(AlgorithmParameters::Oid(c)) if *c == C::OID);
            if !on_curve {
                return Err(PkixError::AlgorithmMismatch);
            }
            Ok(Self::from_bytes(key_octets(spki)?)?)
        }

        fn to_spki<'s>(
            &self,
            scratch: &'s mut [u8],
        ) -> Result<SubjectPublicKeyInfo<'s>, PkixError> {
            ec_subject_public_key_info::<C>(encoded_into(self, scratch)?)
        }
    }

    /// As the ECDSA key: an `id-ecPublicKey` certificate does not say which of the two
    /// its key is for, its key usage aside.
    impl<C, const PK_LEN: usize> SubjectPublicKey for ECCDHPublicKey<C>
    where
        C: NamedCurve + Curve<PkUncompressed = [u8; PK_LEN]>,
    {
        const SPKI_SCRATCH_LEN: usize = PK_LEN;

        fn from_spki(spki: &SubjectPublicKeyInfo<'_>) -> Result<Self, PkixError> {
            let on_curve = spki.algorithm.algorithm == oid::ID_EC_PUBLIC_KEY
                && matches!(&spki.algorithm.parameters, Some(AlgorithmParameters::Oid(c)) if *c == C::OID);
            if !on_curve {
                return Err(PkixError::AlgorithmMismatch);
            }
            Ok(Self::from_bytes(key_octets(spki)?)?)
        }

        fn to_spki<'s>(
            &self,
            scratch: &'s mut [u8],
        ) -> Result<SubjectPublicKeyInfo<'s>, PkixError> {
            ec_subject_public_key_info::<C>(encoded_into(self, scratch)?)
        }
    }
}

#[cfg(feature = "ecdh")]
mod xdh {
    use bouncycastle_core::traits::PublicKey;
    use bouncycastle_ec::x448::X448PublicKey;
    use bouncycastle_ec::x25519::X25519PublicKey;

    use crate::PkixError;
    use crate::asn1::{BitString, Oid};
    use crate::x509::algorithms::{SubjectPublicKey, encoded_into, key_octets};
    use crate::x509::certificate::{AlgorithmIdentifier, SubjectPublicKeyInfo};
    use crate::x509::oid;

    /// The key octets of `spki` if its algorithm is `algorithm` with no parameters: "For
    /// all of the OIDs, the parameters MUST be absent" (RFC 8410 Section 3).
    fn octets<'a>(
        spki: &SubjectPublicKeyInfo<'a>,
        algorithm: Oid<'static>,
    ) -> Result<&'a [u8], PkixError> {
        if spki.algorithm != AlgorithmIdentifier::new(algorithm) {
            return Err(PkixError::AlgorithmMismatch);
        }
        key_octets(spki)
    }

    /// `id-X25519`, the key its 32 octets (RFC 8410 Section 4).
    impl SubjectPublicKey for X25519PublicKey {
        const SPKI_SCRATCH_LEN: usize = 32;

        fn from_spki(spki: &SubjectPublicKeyInfo<'_>) -> Result<Self, PkixError> {
            Ok(Self::from_bytes(octets(spki, oid::ID_X25519)?)?)
        }

        fn to_spki<'s>(
            &self,
            scratch: &'s mut [u8],
        ) -> Result<SubjectPublicKeyInfo<'s>, PkixError> {
            Ok(SubjectPublicKeyInfo {
                algorithm: AlgorithmIdentifier::new(oid::ID_X25519),
                subject_public_key: BitString::new(0, encoded_into(self, scratch)?)?,
            })
        }
    }

    /// `id-X448`, the key its 56 octets (RFC 8410 Section 4).
    impl SubjectPublicKey for X448PublicKey {
        const SPKI_SCRATCH_LEN: usize = 56;

        fn from_spki(spki: &SubjectPublicKeyInfo<'_>) -> Result<Self, PkixError> {
            Ok(Self::from_bytes(octets(spki, oid::ID_X448)?)?)
        }

        fn to_spki<'s>(
            &self,
            scratch: &'s mut [u8],
        ) -> Result<SubjectPublicKeyInfo<'s>, PkixError> {
            Ok(SubjectPublicKeyInfo {
                algorithm: AlgorithmIdentifier::new(oid::ID_X448),
                subject_public_key: BitString::new(0, encoded_into(self, scratch)?)?,
            })
        }
    }
}

#[cfg(feature = "eddsa")]
mod eddsa {
    use bouncycastle_core::traits::PublicKey;
    use bouncycastle_ec::ed448::Ed448PublicKey;
    use bouncycastle_ec::ed25519::Ed25519PublicKey;

    use crate::PkixError;
    use crate::asn1::{BitString, Oid};
    use crate::x509::algorithms::{SubjectPublicKey, encoded_into, key_octets};
    use crate::x509::certificate::{AlgorithmIdentifier, SubjectPublicKeyInfo};
    use crate::x509::oid;

    /// The key octets of `spki` if its algorithm is `algorithm` with no parameters: "For
    /// all of the OIDs, the parameters MUST be absent" (RFC 8410 Section 3).
    fn octets<'a>(
        spki: &SubjectPublicKeyInfo<'a>,
        algorithm: Oid<'static>,
    ) -> Result<&'a [u8], PkixError> {
        if spki.algorithm != AlgorithmIdentifier::new(algorithm) {
            return Err(PkixError::AlgorithmMismatch);
        }
        key_octets(spki)
    }

    /// `id-Ed25519`, the key its 32 octets (RFC 8410 Section 4).
    impl SubjectPublicKey for Ed25519PublicKey {
        const SPKI_SCRATCH_LEN: usize = 32;

        fn from_spki(spki: &SubjectPublicKeyInfo<'_>) -> Result<Self, PkixError> {
            Ok(Self::from_bytes(octets(spki, oid::ID_ED25519)?)?)
        }

        fn to_spki<'s>(
            &self,
            scratch: &'s mut [u8],
        ) -> Result<SubjectPublicKeyInfo<'s>, PkixError> {
            Ok(SubjectPublicKeyInfo {
                algorithm: AlgorithmIdentifier::new(oid::ID_ED25519),
                subject_public_key: BitString::new(0, encoded_into(self, scratch)?)?,
            })
        }
    }

    /// `id-Ed448`, the key its 57 octets (RFC 8410 Section 4).
    impl SubjectPublicKey for Ed448PublicKey {
        const SPKI_SCRATCH_LEN: usize = 57;

        fn from_spki(spki: &SubjectPublicKeyInfo<'_>) -> Result<Self, PkixError> {
            Ok(Self::from_bytes(octets(spki, oid::ID_ED448)?)?)
        }

        fn to_spki<'s>(
            &self,
            scratch: &'s mut [u8],
        ) -> Result<SubjectPublicKeyInfo<'s>, PkixError> {
            Ok(SubjectPublicKeyInfo {
                algorithm: AlgorithmIdentifier::new(oid::ID_ED448),
                subject_public_key: BitString::new(0, encoded_into(self, scratch)?)?,
            })
        }
    }
}

#[cfg(feature = "mldsa")]
mod mldsa {
    use bouncycastle_core::traits::PublicKey;
    use bouncycastle_pqc::mldsa::{MLDSA44PublicKey, MLDSA65PublicKey, MLDSA87PublicKey};

    use crate::PkixError;
    use crate::asn1::{BitString, Oid};
    use crate::operator::algorithms::MlDsa;
    use crate::x509::algorithms::{SubjectPublicKey, encoded_into, key_octets};
    use crate::x509::certificate::{AlgorithmIdentifier, SubjectPublicKeyInfo};
    use crate::x509::oid;

    /// The `SubjectPublicKeyInfo` of an ML-DSA public key: the parameter set's identifier
    /// with no parameters, and `public_key`, the FIPS 204 encoding (what
    /// `MLDSAPublicKey::encode` gives), as the key (RFC 9881 Section 4).
    ///
    /// # Errors
    /// [`PkixError::Asn1`] if `public_key` is empty.
    pub fn ml_dsa_subject_public_key_info<A: MlDsa<SIG_LEN>, const SIG_LEN: usize>(
        public_key: &[u8],
    ) -> Result<SubjectPublicKeyInfo<'_>, PkixError> {
        Ok(SubjectPublicKeyInfo {
            algorithm: AlgorithmIdentifier::new(A::ALGORITHM),
            subject_public_key: BitString::new(0, public_key)?,
        })
    }

    /// The parameter set's identifier with no parameters (RFC 9881 Section 2: "The contents
    /// of the parameters component for each algorithm MUST be absent"), and the key its
    /// FIPS 204 encoding.
    fn key_from_spki<K: PublicKey<PK_LEN>, const PK_LEN: usize>(
        spki: &SubjectPublicKeyInfo<'_>,
        algorithm: Oid<'static>,
    ) -> Result<K, PkixError> {
        if spki.algorithm.algorithm != algorithm || spki.algorithm.parameters.is_some() {
            return Err(PkixError::AlgorithmMismatch);
        }
        Ok(K::from_bytes(key_octets(spki)?)?)
    }

    impl SubjectPublicKey for MLDSA44PublicKey {
        const SPKI_SCRATCH_LEN: usize = bouncycastle_pqc::mldsa::MLDSA44_PK_LEN;

        fn from_spki(spki: &SubjectPublicKeyInfo<'_>) -> Result<Self, PkixError> {
            key_from_spki(spki, oid::ID_ML_DSA_44)
        }

        fn to_spki<'s>(
            &self,
            scratch: &'s mut [u8],
        ) -> Result<SubjectPublicKeyInfo<'s>, PkixError> {
            Ok(SubjectPublicKeyInfo {
                algorithm: AlgorithmIdentifier::new(oid::ID_ML_DSA_44),
                subject_public_key: BitString::new(0, encoded_into(self, scratch)?)?,
            })
        }
    }

    impl SubjectPublicKey for MLDSA65PublicKey {
        const SPKI_SCRATCH_LEN: usize = bouncycastle_pqc::mldsa::MLDSA65_PK_LEN;

        fn from_spki(spki: &SubjectPublicKeyInfo<'_>) -> Result<Self, PkixError> {
            key_from_spki(spki, oid::ID_ML_DSA_65)
        }

        fn to_spki<'s>(
            &self,
            scratch: &'s mut [u8],
        ) -> Result<SubjectPublicKeyInfo<'s>, PkixError> {
            Ok(SubjectPublicKeyInfo {
                algorithm: AlgorithmIdentifier::new(oid::ID_ML_DSA_65),
                subject_public_key: BitString::new(0, encoded_into(self, scratch)?)?,
            })
        }
    }

    impl SubjectPublicKey for MLDSA87PublicKey {
        const SPKI_SCRATCH_LEN: usize = bouncycastle_pqc::mldsa::MLDSA87_PK_LEN;

        fn from_spki(spki: &SubjectPublicKeyInfo<'_>) -> Result<Self, PkixError> {
            key_from_spki(spki, oid::ID_ML_DSA_87)
        }

        fn to_spki<'s>(
            &self,
            scratch: &'s mut [u8],
        ) -> Result<SubjectPublicKeyInfo<'s>, PkixError> {
            Ok(SubjectPublicKeyInfo {
                algorithm: AlgorithmIdentifier::new(oid::ID_ML_DSA_87),
                subject_public_key: BitString::new(0, encoded_into(self, scratch)?)?,
            })
        }
    }
}

#[cfg(feature = "mlkem")]
mod mlkem {
    use bouncycastle_core::traits::PublicKey;
    use bouncycastle_pqc::mlkem::{
        MLKEM512, MLKEM512PublicKey, MLKEM768, MLKEM768PublicKey, MLKEM1024, MLKEM1024PublicKey,
    };

    use crate::PkixError;
    use crate::asn1::{BitString, Oid};
    use crate::x509::algorithms::{SubjectPublicKey, encoded_into, key_octets};
    use crate::x509::certificate::{AlgorithmIdentifier, SubjectPublicKeyInfo};
    use crate::x509::oid;

    mod sealed {
        pub trait Sealed {}
    }

    /// One of ML-KEM-512, -768 and -1024, with the identifier of its public key (RFC 9935
    /// Section 3).
    pub trait MlKem: sealed::Sealed {
        /// `id-alg-ml-kem-*`.
        const ALGORITHM: Oid<'static>;
    }

    impl sealed::Sealed for MLKEM512 {}
    impl MlKem for MLKEM512 {
        const ALGORITHM: Oid<'static> = oid::ID_ALG_ML_KEM_512;
    }
    impl sealed::Sealed for MLKEM768 {}
    impl MlKem for MLKEM768 {
        const ALGORITHM: Oid<'static> = oid::ID_ALG_ML_KEM_768;
    }
    impl sealed::Sealed for MLKEM1024 {}
    impl MlKem for MLKEM1024 {
        const ALGORITHM: Oid<'static> = oid::ID_ALG_ML_KEM_1024;
    }

    /// The `SubjectPublicKeyInfo` of an ML-KEM public key: the parameter set's identifier
    /// with no parameters, and `public_key`, the FIPS 203 encapsulation key (what
    /// `MLKEMPublicKey::encode` gives), as the key (RFC 9935 Section 4).
    ///
    /// # Errors
    /// [`PkixError::Asn1`] if `public_key` is empty.
    pub fn ml_kem_subject_public_key_info<A: MlKem>(
        public_key: &[u8],
    ) -> Result<SubjectPublicKeyInfo<'_>, PkixError> {
        Ok(SubjectPublicKeyInfo {
            algorithm: AlgorithmIdentifier::new(A::ALGORITHM),
            subject_public_key: BitString::new(0, public_key)?,
        })
    }

    /// The parameter set's identifier with no parameters (RFC 9935 Section 3: "The
    /// parameters field of the AlgorithmIdentifier for the ML-KEM public key MUST be
    /// absent"), and the key its FIPS 203 encoding.
    fn key_from_spki<A: MlKem, K: PublicKey<PK_LEN>, const PK_LEN: usize>(
        spki: &SubjectPublicKeyInfo<'_>,
    ) -> Result<K, PkixError> {
        if spki.algorithm.algorithm != A::ALGORITHM || spki.algorithm.parameters.is_some() {
            return Err(PkixError::AlgorithmMismatch);
        }
        Ok(K::from_bytes(key_octets(spki)?)?)
    }

    impl SubjectPublicKey for MLKEM512PublicKey {
        const SPKI_SCRATCH_LEN: usize = bouncycastle_pqc::mlkem::MLKEM512_PK_LEN;

        fn from_spki(spki: &SubjectPublicKeyInfo<'_>) -> Result<Self, PkixError> {
            key_from_spki::<MLKEM512, Self, { bouncycastle_pqc::mlkem::MLKEM512_PK_LEN }>(spki)
        }

        fn to_spki<'s>(
            &self,
            scratch: &'s mut [u8],
        ) -> Result<SubjectPublicKeyInfo<'s>, PkixError> {
            ml_kem_subject_public_key_info::<MLKEM512>(encoded_into(self, scratch)?)
        }
    }

    impl SubjectPublicKey for MLKEM768PublicKey {
        const SPKI_SCRATCH_LEN: usize = bouncycastle_pqc::mlkem::MLKEM768_PK_LEN;

        fn from_spki(spki: &SubjectPublicKeyInfo<'_>) -> Result<Self, PkixError> {
            key_from_spki::<MLKEM768, Self, { bouncycastle_pqc::mlkem::MLKEM768_PK_LEN }>(spki)
        }

        fn to_spki<'s>(
            &self,
            scratch: &'s mut [u8],
        ) -> Result<SubjectPublicKeyInfo<'s>, PkixError> {
            ml_kem_subject_public_key_info::<MLKEM768>(encoded_into(self, scratch)?)
        }
    }

    impl SubjectPublicKey for MLKEM1024PublicKey {
        const SPKI_SCRATCH_LEN: usize = bouncycastle_pqc::mlkem::MLKEM1024_PK_LEN;

        fn from_spki(spki: &SubjectPublicKeyInfo<'_>) -> Result<Self, PkixError> {
            key_from_spki::<MLKEM1024, Self, { bouncycastle_pqc::mlkem::MLKEM1024_PK_LEN }>(spki)
        }

        fn to_spki<'s>(
            &self,
            scratch: &'s mut [u8],
        ) -> Result<SubjectPublicKeyInfo<'s>, PkixError> {
            ml_kem_subject_public_key_info::<MLKEM1024>(encoded_into(self, scratch)?)
        }
    }
}

#[cfg(feature = "rsa")]
mod rsa {
    use bouncycastle_core::errors::SignatureError;
    use bouncycastle_modexp::rsa::{
        RSAKEMPublicKey, RSAPublicComponents, RSAPublicKey, RSASSA_PKCS1_v1_5, RSASSA_PSS,
        RSASignatureAlgorithm, RSASize,
    };
    use bouncycastle_utils::secret::ZeroizablePrimitive;

    use crate::PkixError;
    use crate::asn1::{Asn1, BitString, Config, Int, Null, decode_from_slice, encode_to_slice};
    use crate::operator::algorithms::{
        RsaPssHash, RsaPssParameters, RsaWithSha2, pss_identifier, pss_key_allows,
    };
    use crate::x509::algorithms::SubjectPublicKey;
    use crate::x509::certificate::{
        AlgorithmIdentifier, AlgorithmParameters, SubjectPublicKeyInfo,
    };
    use crate::x509::oid;

    /// `RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }` (RFC 8017
    /// Appendix A.1.1).
    #[derive(Asn1)]
    struct RsaPublicKey<'a> {
        modulus: Int<'a>,
        public_exponent: Int<'a>,
    }

    /// Writes the DER `RSAPublicKey` of `key` (RFC 8017 Appendix A.1.1), the form a
    /// `SubjectPublicKeyInfo` carries, into the front of `out` and returns its length, which
    /// is at most `K::K_LEN + 20`.
    ///
    /// # Errors
    /// [`PkixError::Asn1`] with
    /// [`ErrorKind::InsufficientSize`](bouncycastle_pkix::asn1::ErrorKind::InsufficientSize) if
    /// `out` is too short.
    pub fn rsa_public_key_out<K: RSASize>(
        key: &RSAPublicComponents<K>,
        out: &mut [u8],
    ) -> Result<usize, PkixError> {
        // An INTEGER is two's complement, so the modulus, whose top bit a key of size `K`
        // always has set, takes a leading zero octet. The key's own encoding is eight octets
        // longer than the modulus, which is the room for it.
        let mut scratch = K::PublicKeyEncoded::ZEROED;
        let limbs = key.n().as_ref();
        let modulus = scratch.as_mut().get_mut(..=limbs.len() * 8).unwrap_or(&mut []);
        let magnitude = modulus.get_mut(1..).unwrap_or(&mut []);
        for (chunk, limb) in magnitude.chunks_exact_mut(8).zip(limbs.iter().rev()) {
            chunk.copy_from_slice(&limb.to_be_bytes());
        }
        // The exponent is odd and at least 3, so some octet of it is not zero.
        let mut exponent = [0u8; 9];
        exponent[1..].copy_from_slice(&key.e().to_be_bytes());
        let first = exponent.iter().position(|&b| b != 0).unwrap_or(8);
        let start = if exponent[first] & 0x80 != 0 { first - 1 } else { first };
        let encoded = RsaPublicKey {
            modulus: Int::new(modulus)?,
            public_exponent: Int::new(&exponent[start..])?,
        };
        Ok(encode_to_slice(&encoded, out)?.len())
    }

    /// The `SubjectPublicKeyInfo` of an RSA public key: `rsaEncryption` with NULL parameters
    /// (RFC 4055 Section 1.2: "the parameters field MUST contain NULL"), and
    /// `rsa_public_key`, the DER `RSAPublicKey` that [`rsa_public_key_out`] writes, as the
    /// key.
    ///
    /// # Errors
    /// [`PkixError::Asn1`] if `rsa_public_key` is empty.
    pub fn rsa_subject_public_key_info(
        rsa_public_key: &[u8],
    ) -> Result<SubjectPublicKeyInfo<'_>, PkixError> {
        Ok(SubjectPublicKeyInfo {
            algorithm: AlgorithmIdentifier {
                algorithm: oid::RSA_ENCRYPTION,
                parameters: Some(AlgorithmParameters::Null(Null)),
            },
            subject_public_key: BitString::new(0, rsa_public_key)?,
        })
    }

    /// The RSA public key in `spki`, as a key of size `K`: the algorithm must be
    /// `rsaEncryption` with NULL parameters (RFC 4055 Section 1.2) and the key a DER
    /// `RSAPublicKey` in whole octets. `into_key` makes it the key of a signature algorithm.
    ///
    /// # Errors
    /// [`PkixError::AlgorithmMismatch`] if the algorithm is another or its parameters are not
    /// NULL, [`PkixError::Asn1`] if the key is not a DER `RSAPublicKey` of non-negative
    /// integers, and [`PkixError::Signature`] if the BIT STRING has unused bits or the
    /// integers are not a valid key of size `K`.
    pub fn rsa_public_components_from_spki<K: RSASize>(
        spki: &SubjectPublicKeyInfo<'_>,
    ) -> Result<RSAPublicComponents<K>, PkixError> {
        let rsa_encryption = spki.algorithm.algorithm == oid::RSA_ENCRYPTION
            && matches!(spki.algorithm.parameters, Some(AlgorithmParameters::Null(_)));
        if !rsa_encryption {
            return Err(PkixError::AlgorithmMismatch);
        }
        components_from_key_bits(spki)
    }
    /// The DER `RSAPublicKey` in `spki`'s BIT STRING, whatever algorithm names it.
    fn components_from_key_bits<K: RSASize>(
        spki: &SubjectPublicKeyInfo<'_>,
    ) -> Result<RSAPublicComponents<K>, PkixError> {
        if spki.subject_public_key.unused_bits() != 0 {
            return Err(PkixError::Signature(SignatureError::DecodingError(
                "the key BIT STRING has unused bits",
            )));
        }
        let key: RsaPublicKey<'_> =
            decode_from_slice(spki.subject_public_key.data(), &Config::DER)?;
        Ok(RSAPublicComponents::from_be(
            key.modulus.unsigned_bytes()?,
            key.public_exponent.unsigned_bytes()?,
        )?)
    }

    /// The `SubjectPublicKeyInfo` of an RSA public key limited to RSASSA-PSS over `H` and
    /// `P`: `id-RSASSA-PSS` with those `RSASSA-PSS-params` (RFC 4055 Section 3.1), and
    /// `rsa_public_key`, the DER `RSAPublicKey` that [`rsa_public_key_out`] writes, as the
    /// key. A key not so limited goes under [`rsa_subject_public_key_info`].
    ///
    /// # Errors
    /// [`PkixError::Asn1`] if `rsa_public_key` is empty.
    pub fn rsa_pss_subject_public_key_info<H: RsaPssHash, P: RsaPssParameters<H>>(
        rsa_public_key: &[u8],
    ) -> Result<SubjectPublicKeyInfo<'_>, PkixError> {
        Ok(SubjectPublicKeyInfo {
            algorithm: pss_identifier::<H, P>(),
            subject_public_key: BitString::new(0, rsa_public_key)?,
        })
    }

    /// The RSA public key in `spki`, an `id-RSASSA-PSS` key, as the key of RSASSA-PSS over
    /// `H` and `P`. The key's parameters may be absent; present, they limit what the key
    /// verifies (RFC 4055 Section 3.3: "all parameters in the signature structure algorithm
    /// identifier MUST match the parameters in the key structure algorithm identifier except
    /// the saltLength field", which "MUST be greater or equal to that in the key parameters
    /// field"), so they must name `H`, `P`'s MGF1 hash, and a salt no longer than `P`'s. A
    /// key under `rsaEncryption` is read with [`rsa_public_components_from_spki`].
    ///
    /// # Errors
    /// [`PkixError::AlgorithmMismatch`] if the algorithm is another or its parameters do not
    /// allow `H` and `P`, and otherwise as [`rsa_public_components_from_spki`].
    pub fn rsa_pss_public_key_from_spki<K, H, P>(
        spki: &SubjectPublicKeyInfo<'_>,
    ) -> Result<RSAPublicKey<RSASSA_PSS<K, H, P>>, PkixError>
    where
        K: RSASize,
        H: RsaPssHash,
        P: RsaPssParameters<H>,
    {
        if !pss_key_allows::<H, P>(&spki.algorithm) {
            return Err(PkixError::AlgorithmMismatch);
        }
        Ok(components_from_key_bits::<K>(spki)?.into_key())
    }

    impl<K: RSASize, H: RsaWithSha2> SubjectPublicKey for RSAPublicKey<RSASSA_PKCS1_v1_5<K, H>>
    where
        RSASSA_PKCS1_v1_5<K, H>: RSASignatureAlgorithm<Size = K>,
    {
        const SPKI_SCRATCH_LEN: usize = K::K_LEN + 20;

        fn from_spki(spki: &SubjectPublicKeyInfo<'_>) -> Result<Self, PkixError> {
            Ok(rsa_public_components_from_spki::<K>(spki)?.into_key())
        }

        fn to_spki<'s>(
            &self,
            scratch: &'s mut [u8],
        ) -> Result<SubjectPublicKeyInfo<'s>, PkixError> {
            let len = rsa_public_key_out(self.components(), scratch)?;
            rsa_subject_public_key_info(scratch.get(..len).unwrap_or(&[]))
        }
    }

    impl<K, H, P> SubjectPublicKey for RSAPublicKey<RSASSA_PSS<K, H, P>>
    where
        K: RSASize,
        H: RsaPssHash,
        P: RsaPssParameters<H>,
        RSASSA_PSS<K, H, P>: RSASignatureAlgorithm<Size = K>,
    {
        const SPKI_SCRATCH_LEN: usize = K::K_LEN + 20;

        fn from_spki(spki: &SubjectPublicKeyInfo<'_>) -> Result<Self, PkixError> {
            if spki.algorithm.algorithm == oid::RSA_ENCRYPTION {
                return Ok(rsa_public_components_from_spki::<K>(spki)?.into_key());
            }
            rsa_pss_public_key_from_spki::<K, H, P>(spki)
        }

        /// Under `rsaEncryption`, the key not limited to RSASSA-PSS;
        /// [`rsa_pss_subject_public_key_info`] writes one that is.
        fn to_spki<'s>(
            &self,
            scratch: &'s mut [u8],
        ) -> Result<SubjectPublicKeyInfo<'s>, PkixError> {
            let len = rsa_public_key_out(self.components(), scratch)?;
            rsa_subject_public_key_info(scratch.get(..len).unwrap_or(&[]))
        }
    }

    /// An RSA key for key establishment (RSAES-OAEP, RSASVE): from `rsaEncryption` with
    /// NULL parameters, or from `id-RSAES-OAEP` with none. An `id-RSAES-OAEP` key that
    /// carries `RSAES-OAEP-params` is limited to them (RFC 4055 Section 4), which a key
    /// type naming no hash cannot hold it to, so it is refused.
    impl<K: RSASize> SubjectPublicKey for RSAKEMPublicKey<K> {
        const SPKI_SCRATCH_LEN: usize = K::K_LEN + 20;

        fn from_spki(spki: &SubjectPublicKeyInfo<'_>) -> Result<Self, PkixError> {
            let algorithm = &spki.algorithm;
            let rsa_encryption = algorithm.algorithm == oid::RSA_ENCRYPTION
                && matches!(algorithm.parameters, Some(AlgorithmParameters::Null(_)));
            let oaep = algorithm.algorithm == oid::ID_RSAES_OAEP && algorithm.parameters.is_none();
            if !rsa_encryption && !oaep {
                return Err(PkixError::AlgorithmMismatch);
            }
            // `pk.n()` and `pk.e()` of the signing components, which the key-establishment
            // key adds its exponent floor to.
            let components = components_from_key_bits::<K>(spki)?;
            RSAKEMPublicKey::new(components.n(), components.e()).map_err(|_| {
                PkixError::Signature(SignatureError::DecodingError(
                    "not an RSA key-establishment key",
                ))
            })
        }

        /// Under `rsaEncryption`.
        fn to_spki<'s>(
            &self,
            scratch: &'s mut [u8],
        ) -> Result<SubjectPublicKeyInfo<'s>, PkixError> {
            let invalid = |_| PkixError::UnsupportedKeyAlgorithm;
            let components = RSAPublicComponents::<K>::new(self.n(), self.e()).map_err(invalid)?;
            let len = rsa_public_key_out(&components, scratch)?;
            rsa_subject_public_key_info(scratch.get(..len).unwrap_or(&[]))
        }
    }
}
