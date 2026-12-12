//! A private key read from a `PrivateKeyInfo` whose type is known only when it is read, and
//! its signer under an algorithm chosen at run time.

#[cfg(feature = "ecdsa")]
use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512};
#[cfg(all(feature = "rsa", not(feature = "ecdsa")))]
use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512};
#[cfg(feature = "ecdsa")]
use bouncycastle_ec::curve::Curve;
#[cfg(feature = "ecdsa")]
use bouncycastle_ec::ecdsa::{ECDSA, ECDSACurve, ECDSAPrivateKey};
#[cfg(feature = "eddsa")]
use bouncycastle_ec::ed448::{Ed448, Ed448PrivateKey};
#[cfg(feature = "eddsa")]
use bouncycastle_ec::ed25519::{Ed25519, Ed25519PrivateKey};
#[cfg(feature = "ecdsa")]
use bouncycastle_ec::{Bp256r1, Bp384r1, Bp512r1, P256, P384, P521, Secp256K1};
#[cfg(feature = "rsa")]
use bouncycastle_modexp::rsa::{
    Conventional, RSA2048, RSA3072, RSA4096, RSAPrivateComponents, RSAPrivateKey,
    RSASSA_PKCS1_v1_5, RSASSA_PSS, RSASigningSize,
};
#[cfg(feature = "mldsa")]
use bouncycastle_pqc::mldsa::{
    MLDSA44, MLDSA44_SIG_LEN, MLDSA44PrivateKey, MLDSA65, MLDSA65_SIG_LEN, MLDSA65PrivateKey,
    MLDSA87, MLDSA87_SIG_LEN, MLDSA87PrivateKey,
};

use bouncycastle_core::traits::RNG;

use crate::PkixError;
#[cfg(feature = "rsa")]
use crate::operator::DeterministicKeySigner;
#[cfg(feature = "eddsa")]
use crate::operator::OneShotKeySigner;
use crate::operator::{ContentSigner, KeySigner, MAX_DIGEST_LEN, PkixSignatureAlgorithm};
use crate::pkcs::PrivateKeyInfo;
#[cfg(any(feature = "ecdsa", feature = "rsa"))]
use crate::x509::AlgorithmParameters;
#[cfg(feature = "ecdsa")]
use crate::x509::algorithms::NamedCurve;
use crate::x509::{AlgorithmIdentifier, oid};

#[cfg(any(feature = "ecdsa", feature = "rsa"))]
/// One of two signers.
enum Either<A, B> {
    Left(A),
    Right(B),
}

#[cfg(any(feature = "ecdsa", feature = "rsa"))]
impl<A: ContentSigner, B: ContentSigner> ContentSigner for Either<A, B> {
    fn algorithm_identifier(&self) -> AlgorithmIdentifier<'static> {
        match self {
            Either::Left(signer) => signer.algorithm_identifier(),
            Either::Right(signer) => signer.algorithm_identifier(),
        }
    }

    fn max_signature_value_len(&self) -> usize {
        match self {
            Either::Left(signer) => signer.max_signature_value_len(),
            Either::Right(signer) => signer.max_signature_value_len(),
        }
    }

    fn do_update(&mut self, data: &[u8]) {
        match self {
            Either::Left(signer) => signer.do_update(data),
            Either::Right(signer) => signer.do_update(data),
        }
    }

    fn do_final_out(self, out: &mut [u8]) -> Result<usize, PkixError> {
        match self {
            Either::Left(signer) => signer.do_final_out(out),
            Either::Right(signer) => signer.do_final_out(out),
        }
    }

    fn digest_algorithm_identifier(&self) -> Result<AlgorithmIdentifier<'static>, PkixError> {
        match self {
            Either::Left(signer) => signer.digest_algorithm_identifier(),
            Either::Right(signer) => signer.digest_algorithm_identifier(),
        }
    }

    fn content_digest_out(
        &self,
        content: &[u8],
        out: &mut [u8; MAX_DIGEST_LEN],
    ) -> Result<usize, PkixError> {
        match self {
            Either::Left(signer) => signer.content_digest_out(content, out),
            Either::Right(signer) => signer.content_digest_out(content, out),
        }
    }
}

#[cfg(any(feature = "ecdsa", feature = "rsa"))]
/// One of four signers.
type Four<A, B, C, D> = Either<Either<A, B>, Either<C, D>>;

/// Whether `algorithm` is what a signer under `A` writes as its own.
fn names<A: PkixSignatureAlgorithm<SIG_LEN>, const SIG_LEN: usize>(
    algorithm: &AlgorithmIdentifier<'_>,
) -> bool {
    *algorithm == A::algorithm_identifier()
}

#[cfg(feature = "ecdsa")]
/// An EC key on `C` under each hash ECDSA signs with here: an ECDSA key type names its
/// hash, which a `PrivateKeyInfo` does not, and a signer borrows its key.
struct EcKeys<C: ECDSACurve> {
    sha224: ECDSAPrivateKey<C, SHA224>,
    sha256: ECDSAPrivateKey<C, SHA256>,
    sha384: ECDSAPrivateKey<C, SHA384>,
    sha512: ECDSAPrivateKey<C, SHA512>,
}

#[cfg(feature = "ecdsa")]
type EcKeySigner<'k, C, H, const SIG_LEN: usize> =
    KeySigner<'k, ECDSA<C, H>, ECDSAPrivateKey<C, H>, SIG_LEN>;
#[cfg(feature = "ecdsa")]
type EcSigner<'k, C, const SIG_LEN: usize> = Four<
    EcKeySigner<'k, C, SHA224, SIG_LEN>,
    EcKeySigner<'k, C, SHA256, SIG_LEN>,
    EcKeySigner<'k, C, SHA384, SIG_LEN>,
    EcKeySigner<'k, C, SHA512, SIG_LEN>,
>;

#[cfg(feature = "ecdsa")]
impl<C: NamedCurve + ECDSACurve> EcKeys<C> {
    fn from_info<const SK_LEN: usize, const PK_LEN: usize>(
        info: &PrivateKeyInfo<'_>,
    ) -> Result<Self, PkixError>
    where
        C: Curve<ScalarBytes = [u8; SK_LEN], PkUncompressed = [u8; PK_LEN]>,
    {
        let sha256: ECDSAPrivateKey<C, SHA256> = info.key()?;
        Ok(EcKeys {
            sha224: sha256.with_hash(),
            sha384: sha256.with_hash(),
            sha512: sha256.with_hash(),
            sha256,
        })
    }

    /// The longest signature value, which the curve fixes and the hash does not change.
    fn max_signature_len<const SIG_LEN: usize>(&self) -> usize
    where
        C: Curve<Signature = [u8; SIG_LEN]>,
    {
        <ECDSA<C, SHA256> as PkixSignatureAlgorithm<SIG_LEN>>::MAX_SIGNATURE_VALUE_LEN
    }

    fn signer<'k, const SIG_LEN: usize>(
        &'k self,
        algorithm: &AlgorithmIdentifier<'_>,
        rng: &mut dyn RNG,
    ) -> Result<EcSigner<'k, C, SIG_LEN>, PkixError>
    where
        C: Curve<Signature = [u8; SIG_LEN]>,
    {
        Ok(if names::<ECDSA<C, SHA224>, SIG_LEN>(algorithm) {
            Either::Left(Either::Left(KeySigner::new(&self.sha224, rng)?))
        } else if names::<ECDSA<C, SHA256>, SIG_LEN>(algorithm) {
            Either::Left(Either::Right(KeySigner::new(&self.sha256, rng)?))
        } else if names::<ECDSA<C, SHA384>, SIG_LEN>(algorithm) {
            Either::Right(Either::Left(KeySigner::new(&self.sha384, rng)?))
        } else if names::<ECDSA<C, SHA512>, SIG_LEN>(algorithm) {
            Either::Right(Either::Right(KeySigner::new(&self.sha512, rng)?))
        } else {
            return Err(PkixError::AlgorithmMismatch);
        })
    }
}

#[cfg(feature = "rsa")]
type Pkcs1<K, H> = RSASSA_PKCS1_v1_5<K, H>;
#[cfg(feature = "rsa")]
type Pss<K, H> = RSASSA_PSS<K, H, Conventional>;

#[cfg(feature = "rsa")]
/// An RSA key of size `K` under each scheme it signs with here, a signer borrowing its key
/// as the key of one: RSASSA-PKCS1-v1_5 and RSASSA-PSS with MGF1 over the message hash and
/// a salt of its length, each over SHA-224, SHA-256, SHA-384 and SHA-512.
struct RsaKeys<K: RSASigningSize> {
    pkcs1_sha224: RSAPrivateKey<Pkcs1<K, SHA224>>,
    pkcs1_sha256: RSAPrivateKey<Pkcs1<K, SHA256>>,
    pkcs1_sha384: RSAPrivateKey<Pkcs1<K, SHA384>>,
    pkcs1_sha512: RSAPrivateKey<Pkcs1<K, SHA512>>,
    pss_sha224: RSAPrivateKey<Pss<K, SHA224>>,
    pss_sha256: RSAPrivateKey<Pss<K, SHA256>>,
    pss_sha384: RSAPrivateKey<Pss<K, SHA384>>,
    pss_sha512: RSAPrivateKey<Pss<K, SHA512>>,
}

#[cfg(feature = "rsa")]
type RsaPkcs1Signer<'k, K, H, const SIG_LEN: usize> =
    DeterministicKeySigner<'k, Pkcs1<K, H>, RSAPrivateKey<Pkcs1<K, H>>, SIG_LEN>;
#[cfg(feature = "rsa")]
type RsaPssSigner<'k, K, H, const SIG_LEN: usize> =
    KeySigner<'k, Pss<K, H>, RSAPrivateKey<Pss<K, H>>, SIG_LEN>;
#[cfg(feature = "rsa")]
type RsaSigner<'k, K, const SIG_LEN: usize> = Either<
    Four<
        RsaPkcs1Signer<'k, K, SHA224, SIG_LEN>,
        RsaPkcs1Signer<'k, K, SHA256, SIG_LEN>,
        RsaPkcs1Signer<'k, K, SHA384, SIG_LEN>,
        RsaPkcs1Signer<'k, K, SHA512, SIG_LEN>,
    >,
    Four<
        RsaPssSigner<'k, K, SHA224, SIG_LEN>,
        RsaPssSigner<'k, K, SHA256, SIG_LEN>,
        RsaPssSigner<'k, K, SHA384, SIG_LEN>,
        RsaPssSigner<'k, K, SHA512, SIG_LEN>,
    >,
>;

#[cfg(feature = "rsa")]
impl RsaKeys<RSA2048> {
    fn from_components(components: &RSAPrivateComponents<RSA2048>) -> Self {
        RsaKeys {
            pkcs1_sha224: components.key(),
            pkcs1_sha256: components.key(),
            pkcs1_sha384: components.key(),
            pkcs1_sha512: components.key(),
            pss_sha224: components.key(),
            pss_sha256: components.key(),
            pss_sha384: components.key(),
            pss_sha512: components.key(),
        }
    }

    fn signer<'k>(
        &'k self,
        algorithm: &AlgorithmIdentifier<'_>,
        rng: &mut dyn RNG,
    ) -> Result<RsaSigner<'k, RSA2048, 256>, PkixError> {
        type K = RSA2048;
        const N: usize = 256;
        Ok(if names::<Pkcs1<K, SHA224>, N>(algorithm) {
            Either::Left(Either::Left(Either::Left(DeterministicKeySigner::new(
                &self.pkcs1_sha224,
            )?)))
        } else if names::<Pkcs1<K, SHA256>, N>(algorithm) {
            Either::Left(Either::Left(Either::Right(DeterministicKeySigner::new(
                &self.pkcs1_sha256,
            )?)))
        } else if names::<Pkcs1<K, SHA384>, N>(algorithm) {
            Either::Left(Either::Right(Either::Left(DeterministicKeySigner::new(
                &self.pkcs1_sha384,
            )?)))
        } else if names::<Pkcs1<K, SHA512>, N>(algorithm) {
            Either::Left(Either::Right(Either::Right(DeterministicKeySigner::new(
                &self.pkcs1_sha512,
            )?)))
        } else if names::<Pss<K, SHA224>, N>(algorithm) {
            Either::Right(Either::Left(Either::Left(KeySigner::new(&self.pss_sha224, rng)?)))
        } else if names::<Pss<K, SHA256>, N>(algorithm) {
            Either::Right(Either::Left(Either::Right(KeySigner::new(&self.pss_sha256, rng)?)))
        } else if names::<Pss<K, SHA384>, N>(algorithm) {
            Either::Right(Either::Right(Either::Left(KeySigner::new(&self.pss_sha384, rng)?)))
        } else if names::<Pss<K, SHA512>, N>(algorithm) {
            Either::Right(Either::Right(Either::Right(KeySigner::new(&self.pss_sha512, rng)?)))
        } else {
            return Err(PkixError::AlgorithmMismatch);
        })
    }
}

#[cfg(feature = "rsa")]
impl RsaKeys<RSA3072> {
    fn from_components(components: &RSAPrivateComponents<RSA3072>) -> Self {
        RsaKeys {
            pkcs1_sha224: components.key(),
            pkcs1_sha256: components.key(),
            pkcs1_sha384: components.key(),
            pkcs1_sha512: components.key(),
            pss_sha224: components.key(),
            pss_sha256: components.key(),
            pss_sha384: components.key(),
            pss_sha512: components.key(),
        }
    }

    fn signer<'k>(
        &'k self,
        algorithm: &AlgorithmIdentifier<'_>,
        rng: &mut dyn RNG,
    ) -> Result<RsaSigner<'k, RSA3072, 384>, PkixError> {
        type K = RSA3072;
        const N: usize = 384;
        Ok(if names::<Pkcs1<K, SHA224>, N>(algorithm) {
            Either::Left(Either::Left(Either::Left(DeterministicKeySigner::new(
                &self.pkcs1_sha224,
            )?)))
        } else if names::<Pkcs1<K, SHA256>, N>(algorithm) {
            Either::Left(Either::Left(Either::Right(DeterministicKeySigner::new(
                &self.pkcs1_sha256,
            )?)))
        } else if names::<Pkcs1<K, SHA384>, N>(algorithm) {
            Either::Left(Either::Right(Either::Left(DeterministicKeySigner::new(
                &self.pkcs1_sha384,
            )?)))
        } else if names::<Pkcs1<K, SHA512>, N>(algorithm) {
            Either::Left(Either::Right(Either::Right(DeterministicKeySigner::new(
                &self.pkcs1_sha512,
            )?)))
        } else if names::<Pss<K, SHA224>, N>(algorithm) {
            Either::Right(Either::Left(Either::Left(KeySigner::new(&self.pss_sha224, rng)?)))
        } else if names::<Pss<K, SHA256>, N>(algorithm) {
            Either::Right(Either::Left(Either::Right(KeySigner::new(&self.pss_sha256, rng)?)))
        } else if names::<Pss<K, SHA384>, N>(algorithm) {
            Either::Right(Either::Right(Either::Left(KeySigner::new(&self.pss_sha384, rng)?)))
        } else if names::<Pss<K, SHA512>, N>(algorithm) {
            Either::Right(Either::Right(Either::Right(KeySigner::new(&self.pss_sha512, rng)?)))
        } else {
            return Err(PkixError::AlgorithmMismatch);
        })
    }
}

#[cfg(feature = "rsa")]
impl RsaKeys<RSA4096> {
    fn from_components(components: &RSAPrivateComponents<RSA4096>) -> Self {
        RsaKeys {
            pkcs1_sha224: components.key(),
            pkcs1_sha256: components.key(),
            pkcs1_sha384: components.key(),
            pkcs1_sha512: components.key(),
            pss_sha224: components.key(),
            pss_sha256: components.key(),
            pss_sha384: components.key(),
            pss_sha512: components.key(),
        }
    }

    fn signer<'k>(
        &'k self,
        algorithm: &AlgorithmIdentifier<'_>,
        rng: &mut dyn RNG,
    ) -> Result<RsaSigner<'k, RSA4096, 512>, PkixError> {
        type K = RSA4096;
        const N: usize = 512;
        Ok(if names::<Pkcs1<K, SHA224>, N>(algorithm) {
            Either::Left(Either::Left(Either::Left(DeterministicKeySigner::new(
                &self.pkcs1_sha224,
            )?)))
        } else if names::<Pkcs1<K, SHA256>, N>(algorithm) {
            Either::Left(Either::Left(Either::Right(DeterministicKeySigner::new(
                &self.pkcs1_sha256,
            )?)))
        } else if names::<Pkcs1<K, SHA384>, N>(algorithm) {
            Either::Left(Either::Right(Either::Left(DeterministicKeySigner::new(
                &self.pkcs1_sha384,
            )?)))
        } else if names::<Pkcs1<K, SHA512>, N>(algorithm) {
            Either::Left(Either::Right(Either::Right(DeterministicKeySigner::new(
                &self.pkcs1_sha512,
            )?)))
        } else if names::<Pss<K, SHA224>, N>(algorithm) {
            Either::Right(Either::Left(Either::Left(KeySigner::new(&self.pss_sha224, rng)?)))
        } else if names::<Pss<K, SHA256>, N>(algorithm) {
            Either::Right(Either::Left(Either::Right(KeySigner::new(&self.pss_sha256, rng)?)))
        } else if names::<Pss<K, SHA384>, N>(algorithm) {
            Either::Right(Either::Right(Either::Left(KeySigner::new(&self.pss_sha384, rng)?)))
        } else if names::<Pss<K, SHA512>, N>(algorithm) {
            Either::Right(Either::Right(Either::Right(KeySigner::new(&self.pss_sha512, rng)?)))
        } else {
            return Err(PkixError::AlgorithmMismatch);
        })
    }
}

// One key, held once per algorithm it signs under: boxing would need an allocator.
#[allow(clippy::large_enum_variant)]
enum Keys {
    #[cfg(feature = "ecdsa")]
    P256(EcKeys<P256>),
    #[cfg(feature = "ecdsa")]
    P384(EcKeys<P384>),
    #[cfg(feature = "ecdsa")]
    P521(EcKeys<P521>),
    #[cfg(feature = "ecdsa")]
    Secp256K1(EcKeys<Secp256K1>),
    #[cfg(feature = "ecdsa")]
    Bp256r1(EcKeys<Bp256r1>),
    #[cfg(feature = "ecdsa")]
    Bp384r1(EcKeys<Bp384r1>),
    #[cfg(feature = "ecdsa")]
    Bp512r1(EcKeys<Bp512r1>),
    #[cfg(feature = "eddsa")]
    Ed25519(Ed25519PrivateKey),
    #[cfg(feature = "eddsa")]
    Ed448(Ed448PrivateKey),
    #[cfg(feature = "mldsa")]
    MlDsa44(MLDSA44PrivateKey),
    #[cfg(feature = "mldsa")]
    MlDsa65(MLDSA65PrivateKey),
    #[cfg(feature = "mldsa")]
    MlDsa87(MLDSA87PrivateKey),
    #[cfg(feature = "rsa")]
    Rsa2048(RsaKeys<RSA2048>),
    #[cfg(feature = "rsa")]
    Rsa3072(RsaKeys<RSA3072>),
    #[cfg(feature = "rsa")]
    Rsa4096(RsaKeys<RSA4096>),
}

#[allow(clippy::large_enum_variant)]
enum Signer<'k> {
    #[cfg(feature = "ecdsa")]
    P256(EcSigner<'k, P256, 64>),
    #[cfg(feature = "ecdsa")]
    P384(EcSigner<'k, P384, 96>),
    #[cfg(feature = "ecdsa")]
    P521(EcSigner<'k, P521, 132>),
    #[cfg(feature = "ecdsa")]
    Secp256K1(EcSigner<'k, Secp256K1, 64>),
    #[cfg(feature = "ecdsa")]
    Bp256r1(EcSigner<'k, Bp256r1, 64>),
    #[cfg(feature = "ecdsa")]
    Bp384r1(EcSigner<'k, Bp384r1, 96>),
    #[cfg(feature = "ecdsa")]
    Bp512r1(EcSigner<'k, Bp512r1, 128>),
    #[cfg(feature = "eddsa")]
    Ed25519(OneShotKeySigner<'k, 'k, Ed25519, Ed25519PrivateKey, 64>),
    #[cfg(feature = "eddsa")]
    Ed448(OneShotKeySigner<'k, 'k, Ed448, Ed448PrivateKey, 114>),
    #[cfg(feature = "mldsa")]
    MlDsa44(KeySigner<'k, MLDSA44, MLDSA44PrivateKey, MLDSA44_SIG_LEN>),
    #[cfg(feature = "mldsa")]
    MlDsa65(KeySigner<'k, MLDSA65, MLDSA65PrivateKey, MLDSA65_SIG_LEN>),
    #[cfg(feature = "mldsa")]
    MlDsa87(KeySigner<'k, MLDSA87, MLDSA87PrivateKey, MLDSA87_SIG_LEN>),
    #[cfg(feature = "rsa")]
    Rsa2048(RsaSigner<'k, RSA2048, 256>),
    #[cfg(feature = "rsa")]
    Rsa3072(RsaSigner<'k, RSA3072, 384>),
    #[cfg(feature = "rsa")]
    Rsa4096(RsaSigner<'k, RSA4096, 512>),
}

/// The [`ContentSigner`] an [`AnyPrivateKey`] hands out.
pub struct AnyKeySigner<'k>(Signer<'k>);

impl ContentSigner for AnyKeySigner<'_> {
    fn algorithm_identifier(&self) -> AlgorithmIdentifier<'static> {
        match &self.0 {
            #[cfg(feature = "ecdsa")]
            Signer::P256(signer) => signer.algorithm_identifier(),
            #[cfg(feature = "ecdsa")]
            Signer::P384(signer) => signer.algorithm_identifier(),
            #[cfg(feature = "ecdsa")]
            Signer::P521(signer) => signer.algorithm_identifier(),
            #[cfg(feature = "ecdsa")]
            Signer::Secp256K1(signer) => signer.algorithm_identifier(),
            #[cfg(feature = "ecdsa")]
            Signer::Bp256r1(signer) => signer.algorithm_identifier(),
            #[cfg(feature = "ecdsa")]
            Signer::Bp384r1(signer) => signer.algorithm_identifier(),
            #[cfg(feature = "ecdsa")]
            Signer::Bp512r1(signer) => signer.algorithm_identifier(),
            #[cfg(feature = "eddsa")]
            Signer::Ed25519(signer) => signer.algorithm_identifier(),
            #[cfg(feature = "eddsa")]
            Signer::Ed448(signer) => signer.algorithm_identifier(),
            #[cfg(feature = "mldsa")]
            Signer::MlDsa44(signer) => signer.algorithm_identifier(),
            #[cfg(feature = "mldsa")]
            Signer::MlDsa65(signer) => signer.algorithm_identifier(),
            #[cfg(feature = "mldsa")]
            Signer::MlDsa87(signer) => signer.algorithm_identifier(),
            #[cfg(feature = "rsa")]
            Signer::Rsa2048(signer) => signer.algorithm_identifier(),
            #[cfg(feature = "rsa")]
            Signer::Rsa3072(signer) => signer.algorithm_identifier(),
            #[cfg(feature = "rsa")]
            Signer::Rsa4096(signer) => signer.algorithm_identifier(),
        }
    }

    fn max_signature_value_len(&self) -> usize {
        match &self.0 {
            #[cfg(feature = "ecdsa")]
            Signer::P256(signer) => signer.max_signature_value_len(),
            #[cfg(feature = "ecdsa")]
            Signer::P384(signer) => signer.max_signature_value_len(),
            #[cfg(feature = "ecdsa")]
            Signer::P521(signer) => signer.max_signature_value_len(),
            #[cfg(feature = "ecdsa")]
            Signer::Secp256K1(signer) => signer.max_signature_value_len(),
            #[cfg(feature = "ecdsa")]
            Signer::Bp256r1(signer) => signer.max_signature_value_len(),
            #[cfg(feature = "ecdsa")]
            Signer::Bp384r1(signer) => signer.max_signature_value_len(),
            #[cfg(feature = "ecdsa")]
            Signer::Bp512r1(signer) => signer.max_signature_value_len(),
            #[cfg(feature = "eddsa")]
            Signer::Ed25519(signer) => signer.max_signature_value_len(),
            #[cfg(feature = "eddsa")]
            Signer::Ed448(signer) => signer.max_signature_value_len(),
            #[cfg(feature = "mldsa")]
            Signer::MlDsa44(signer) => signer.max_signature_value_len(),
            #[cfg(feature = "mldsa")]
            Signer::MlDsa65(signer) => signer.max_signature_value_len(),
            #[cfg(feature = "mldsa")]
            Signer::MlDsa87(signer) => signer.max_signature_value_len(),
            #[cfg(feature = "rsa")]
            Signer::Rsa2048(signer) => signer.max_signature_value_len(),
            #[cfg(feature = "rsa")]
            Signer::Rsa3072(signer) => signer.max_signature_value_len(),
            #[cfg(feature = "rsa")]
            Signer::Rsa4096(signer) => signer.max_signature_value_len(),
        }
    }

    fn do_update(&mut self, data: &[u8]) {
        match &mut self.0 {
            #[cfg(feature = "ecdsa")]
            Signer::P256(signer) => signer.do_update(data),
            #[cfg(feature = "ecdsa")]
            Signer::P384(signer) => signer.do_update(data),
            #[cfg(feature = "ecdsa")]
            Signer::P521(signer) => signer.do_update(data),
            #[cfg(feature = "ecdsa")]
            Signer::Secp256K1(signer) => signer.do_update(data),
            #[cfg(feature = "ecdsa")]
            Signer::Bp256r1(signer) => signer.do_update(data),
            #[cfg(feature = "ecdsa")]
            Signer::Bp384r1(signer) => signer.do_update(data),
            #[cfg(feature = "ecdsa")]
            Signer::Bp512r1(signer) => signer.do_update(data),
            #[cfg(feature = "eddsa")]
            Signer::Ed25519(signer) => signer.do_update(data),
            #[cfg(feature = "eddsa")]
            Signer::Ed448(signer) => signer.do_update(data),
            #[cfg(feature = "mldsa")]
            Signer::MlDsa44(signer) => signer.do_update(data),
            #[cfg(feature = "mldsa")]
            Signer::MlDsa65(signer) => signer.do_update(data),
            #[cfg(feature = "mldsa")]
            Signer::MlDsa87(signer) => signer.do_update(data),
            #[cfg(feature = "rsa")]
            Signer::Rsa2048(signer) => signer.do_update(data),
            #[cfg(feature = "rsa")]
            Signer::Rsa3072(signer) => signer.do_update(data),
            #[cfg(feature = "rsa")]
            Signer::Rsa4096(signer) => signer.do_update(data),
        }
    }

    fn do_final_out(self, out: &mut [u8]) -> Result<usize, PkixError> {
        match self.0 {
            #[cfg(feature = "ecdsa")]
            Signer::P256(signer) => signer.do_final_out(out),
            #[cfg(feature = "ecdsa")]
            Signer::P384(signer) => signer.do_final_out(out),
            #[cfg(feature = "ecdsa")]
            Signer::P521(signer) => signer.do_final_out(out),
            #[cfg(feature = "ecdsa")]
            Signer::Secp256K1(signer) => signer.do_final_out(out),
            #[cfg(feature = "ecdsa")]
            Signer::Bp256r1(signer) => signer.do_final_out(out),
            #[cfg(feature = "ecdsa")]
            Signer::Bp384r1(signer) => signer.do_final_out(out),
            #[cfg(feature = "ecdsa")]
            Signer::Bp512r1(signer) => signer.do_final_out(out),
            #[cfg(feature = "eddsa")]
            Signer::Ed25519(signer) => signer.do_final_out(out),
            #[cfg(feature = "eddsa")]
            Signer::Ed448(signer) => signer.do_final_out(out),
            #[cfg(feature = "mldsa")]
            Signer::MlDsa44(signer) => signer.do_final_out(out),
            #[cfg(feature = "mldsa")]
            Signer::MlDsa65(signer) => signer.do_final_out(out),
            #[cfg(feature = "mldsa")]
            Signer::MlDsa87(signer) => signer.do_final_out(out),
            #[cfg(feature = "rsa")]
            Signer::Rsa2048(signer) => signer.do_final_out(out),
            #[cfg(feature = "rsa")]
            Signer::Rsa3072(signer) => signer.do_final_out(out),
            #[cfg(feature = "rsa")]
            Signer::Rsa4096(signer) => signer.do_final_out(out),
        }
    }

    fn digest_algorithm_identifier(&self) -> Result<AlgorithmIdentifier<'static>, PkixError> {
        match &self.0 {
            #[cfg(feature = "ecdsa")]
            Signer::P256(signer) => signer.digest_algorithm_identifier(),
            #[cfg(feature = "ecdsa")]
            Signer::P384(signer) => signer.digest_algorithm_identifier(),
            #[cfg(feature = "ecdsa")]
            Signer::P521(signer) => signer.digest_algorithm_identifier(),
            #[cfg(feature = "ecdsa")]
            Signer::Secp256K1(signer) => signer.digest_algorithm_identifier(),
            #[cfg(feature = "ecdsa")]
            Signer::Bp256r1(signer) => signer.digest_algorithm_identifier(),
            #[cfg(feature = "ecdsa")]
            Signer::Bp384r1(signer) => signer.digest_algorithm_identifier(),
            #[cfg(feature = "ecdsa")]
            Signer::Bp512r1(signer) => signer.digest_algorithm_identifier(),
            #[cfg(feature = "eddsa")]
            Signer::Ed25519(signer) => signer.digest_algorithm_identifier(),
            #[cfg(feature = "eddsa")]
            Signer::Ed448(signer) => signer.digest_algorithm_identifier(),
            #[cfg(feature = "mldsa")]
            Signer::MlDsa44(signer) => signer.digest_algorithm_identifier(),
            #[cfg(feature = "mldsa")]
            Signer::MlDsa65(signer) => signer.digest_algorithm_identifier(),
            #[cfg(feature = "mldsa")]
            Signer::MlDsa87(signer) => signer.digest_algorithm_identifier(),
            #[cfg(feature = "rsa")]
            Signer::Rsa2048(signer) => signer.digest_algorithm_identifier(),
            #[cfg(feature = "rsa")]
            Signer::Rsa3072(signer) => signer.digest_algorithm_identifier(),
            #[cfg(feature = "rsa")]
            Signer::Rsa4096(signer) => signer.digest_algorithm_identifier(),
        }
    }

    fn content_digest_out(
        &self,
        content: &[u8],
        out: &mut [u8; MAX_DIGEST_LEN],
    ) -> Result<usize, PkixError> {
        match &self.0 {
            #[cfg(feature = "ecdsa")]
            Signer::P256(signer) => signer.content_digest_out(content, out),
            #[cfg(feature = "ecdsa")]
            Signer::P384(signer) => signer.content_digest_out(content, out),
            #[cfg(feature = "ecdsa")]
            Signer::P521(signer) => signer.content_digest_out(content, out),
            #[cfg(feature = "ecdsa")]
            Signer::Secp256K1(signer) => signer.content_digest_out(content, out),
            #[cfg(feature = "ecdsa")]
            Signer::Bp256r1(signer) => signer.content_digest_out(content, out),
            #[cfg(feature = "ecdsa")]
            Signer::Bp384r1(signer) => signer.content_digest_out(content, out),
            #[cfg(feature = "ecdsa")]
            Signer::Bp512r1(signer) => signer.content_digest_out(content, out),
            #[cfg(feature = "eddsa")]
            Signer::Ed25519(signer) => signer.content_digest_out(content, out),
            #[cfg(feature = "eddsa")]
            Signer::Ed448(signer) => signer.content_digest_out(content, out),
            #[cfg(feature = "mldsa")]
            Signer::MlDsa44(signer) => signer.content_digest_out(content, out),
            #[cfg(feature = "mldsa")]
            Signer::MlDsa65(signer) => signer.content_digest_out(content, out),
            #[cfg(feature = "mldsa")]
            Signer::MlDsa87(signer) => signer.content_digest_out(content, out),
            #[cfg(feature = "rsa")]
            Signer::Rsa2048(signer) => signer.content_digest_out(content, out),
            #[cfg(feature = "rsa")]
            Signer::Rsa3072(signer) => signer.content_digest_out(content, out),
            #[cfg(feature = "rsa")]
            Signer::Rsa4096(signer) => signer.content_digest_out(content, out),
        }
    }
}

/// A private key read from a `PrivateKeyInfo`, its type taken from the algorithm identifier
/// when it is read, for a signer that does not know its key's algorithm in advance: one
/// whose key comes out of a PKCS #12 file, say. A caller that does know names the key type
/// ([`PrivateKeyInfo::key`]) and uses [`KeySigner`], which links only that algorithm.
///
/// What is read follows the crate's `ecdsa`, `eddsa`, `mldsa` and `rsa` features:
/// - EC keys on P-256, P-384, P-521, secp256k1 and the brainpool r1 curves of 256, 384 and
///   512 bits, which sign ECDSA with SHA-224, SHA-256, SHA-384 or SHA-512.
/// - Ed25519 and Ed448 keys.
/// - ML-DSA-44, -65 and -87 keys.
/// - `rsaEncryption` keys of 2048, 3072 and 4096 bits, which sign RSASSA-PKCS1-v1_5 or
///   RSASSA-PSS (MGF1 over the message hash, a salt of its length) with one of the same
///   four hashes.
///
/// # 🚨 Security Considerations 🚨
/// A key type of the workspace names its algorithm, and a signer borrows its key, so an EC
/// key is held four times, once under each hash, and an RSA key eight times, once under
/// each scheme and hash; each of those is wiped when the key is dropped. The value is
/// large (an RSA-4096 key is some 24 kB) and is returned by value, so a caller that moves
/// it leaves copies behind that nothing wipes: put it where it is to stay, a `Box` say.
pub struct AnyPrivateKey {
    keys: Keys,
}

impl AnyPrivateKey {
    /// The key in `info`, read as its key type's
    /// [`Pkcs8PrivateKey`](crate::pkcs::algorithms::Pkcs8PrivateKey) reads it.
    ///
    /// # Errors
    /// [`PkixError::UnsupportedKeyAlgorithm`] if the algorithm, curve or RSA modulus size is
    /// not one of those listed, and otherwise as the key type's reading.
    pub fn from_private_key_info(info: &PrivateKeyInfo<'_>) -> Result<Self, PkixError> {
        let algorithm = &info.private_key_algorithm.algorithm;
        #[cfg(feature = "ecdsa")]
        if *algorithm == oid::ID_EC_PUBLIC_KEY {
            let Some(AlgorithmParameters::Oid(curve)) = &info.private_key_algorithm.parameters
            else {
                // Explicit or implicit parameters: not a curve that is listed.
                return Err(PkixError::UnsupportedKeyAlgorithm);
            };
            return Ok(AnyPrivateKey {
                keys: if *curve == P256::OID {
                    Keys::P256(EcKeys::from_info(info)?)
                } else if *curve == P384::OID {
                    Keys::P384(EcKeys::from_info(info)?)
                } else if *curve == P521::OID {
                    Keys::P521(EcKeys::from_info(info)?)
                } else if *curve == Secp256K1::OID {
                    Keys::Secp256K1(EcKeys::from_info(info)?)
                } else if *curve == Bp256r1::OID {
                    Keys::Bp256r1(EcKeys::from_info(info)?)
                } else if *curve == Bp384r1::OID {
                    Keys::Bp384r1(EcKeys::from_info(info)?)
                } else if *curve == Bp512r1::OID {
                    Keys::Bp512r1(EcKeys::from_info(info)?)
                } else {
                    return Err(PkixError::UnsupportedKeyAlgorithm);
                },
            });
        }
        #[cfg(feature = "eddsa")]
        {
            if *algorithm == oid::ID_ED25519 {
                return Ok(AnyPrivateKey { keys: Keys::Ed25519(info.key()?) });
            }
            if *algorithm == oid::ID_ED448 {
                return Ok(AnyPrivateKey { keys: Keys::Ed448(info.key()?) });
            }
        }
        #[cfg(feature = "mldsa")]
        {
            if *algorithm == oid::ID_ML_DSA_44 {
                return Ok(AnyPrivateKey { keys: Keys::MlDsa44(info.key()?) });
            }
            if *algorithm == oid::ID_ML_DSA_65 {
                return Ok(AnyPrivateKey { keys: Keys::MlDsa65(info.key()?) });
            }
            if *algorithm == oid::ID_ML_DSA_87 {
                return Ok(AnyPrivateKey { keys: Keys::MlDsa87(info.key()?) });
            }
        }
        #[cfg(feature = "rsa")]
        if *algorithm == oid::RSA_ENCRYPTION {
            use crate::pkcs::algorithms::{
                rsa_modulus_len, rsa_private_components_from_info as components,
            };
            let keys = match rsa_modulus_len(info)? {
                256 => Keys::Rsa2048(RsaKeys::<RSA2048>::from_components(&components(info)?)),
                384 => Keys::Rsa3072(RsaKeys::<RSA3072>::from_components(&components(info)?)),
                512 => Keys::Rsa4096(RsaKeys::<RSA4096>::from_components(&components(info)?)),
                _ => return Err(PkixError::UnsupportedKeyAlgorithm),
            };
            return Ok(AnyPrivateKey { keys });
        }
        Err(PkixError::UnsupportedKeyAlgorithm)
    }

    /// The key's algorithm, as its `PrivateKeyInfo` and its certificate carry it.
    pub fn algorithm(&self) -> AlgorithmIdentifier<'static> {
        #[cfg(feature = "ecdsa")]
        fn ec<C: NamedCurve>() -> AlgorithmIdentifier<'static> {
            AlgorithmIdentifier {
                algorithm: oid::ID_EC_PUBLIC_KEY,
                parameters: Some(AlgorithmParameters::Oid(C::OID)),
            }
        }
        match &self.keys {
            #[cfg(feature = "ecdsa")]
            Keys::P256(_) => ec::<P256>(),
            #[cfg(feature = "ecdsa")]
            Keys::P384(_) => ec::<P384>(),
            #[cfg(feature = "ecdsa")]
            Keys::P521(_) => ec::<P521>(),
            #[cfg(feature = "ecdsa")]
            Keys::Secp256K1(_) => ec::<Secp256K1>(),
            #[cfg(feature = "ecdsa")]
            Keys::Bp256r1(_) => ec::<Bp256r1>(),
            #[cfg(feature = "ecdsa")]
            Keys::Bp384r1(_) => ec::<Bp384r1>(),
            #[cfg(feature = "ecdsa")]
            Keys::Bp512r1(_) => ec::<Bp512r1>(),
            #[cfg(feature = "eddsa")]
            Keys::Ed25519(_) => AlgorithmIdentifier::new(oid::ID_ED25519),
            #[cfg(feature = "eddsa")]
            Keys::Ed448(_) => AlgorithmIdentifier::new(oid::ID_ED448),
            #[cfg(feature = "mldsa")]
            Keys::MlDsa44(_) => AlgorithmIdentifier::new(oid::ID_ML_DSA_44),
            #[cfg(feature = "mldsa")]
            Keys::MlDsa65(_) => AlgorithmIdentifier::new(oid::ID_ML_DSA_65),
            #[cfg(feature = "mldsa")]
            Keys::MlDsa87(_) => AlgorithmIdentifier::new(oid::ID_ML_DSA_87),
            #[cfg(feature = "rsa")]
            Keys::Rsa2048(_) => AlgorithmIdentifier {
                algorithm: oid::RSA_ENCRYPTION,
                parameters: Some(AlgorithmParameters::Null(crate::asn1::Null)),
            },
            #[cfg(feature = "rsa")]
            Keys::Rsa3072(_) => AlgorithmIdentifier {
                algorithm: oid::RSA_ENCRYPTION,
                parameters: Some(AlgorithmParameters::Null(crate::asn1::Null)),
            },
            #[cfg(feature = "rsa")]
            Keys::Rsa4096(_) => AlgorithmIdentifier {
                algorithm: oid::RSA_ENCRYPTION,
                parameters: Some(AlgorithmParameters::Null(crate::asn1::Null)),
            },
        }
    }

    /// The key's signer under `algorithm`, a signature algorithm identifier as the signer
    /// will write it, drawing from `rng` what the algorithm needs.
    ///
    /// `scratch` is for an Ed25519 or an Ed448 key, whose signature is over the whole of
    /// what is signed and not a digest of it: the signer gathers it there, and reports
    /// what it needed from its final call if that was more
    /// ([`OneShotKeySigner`](crate::operator::OneShotKeySigner)). No other key uses it,
    /// and it may be empty for one.
    ///
    /// # Errors
    /// [`PkixError::AlgorithmMismatch`] if the key does not sign under `algorithm`, and
    /// [`PkixError::Signature`] if it refuses to make a signer.
    pub fn signer<'k>(
        &'k self,
        algorithm: &AlgorithmIdentifier<'_>,
        rng: &'k mut dyn RNG,
        scratch: &'k mut [u8],
    ) -> Result<AnyKeySigner<'k>, PkixError> {
        let _ = &scratch;
        Ok(AnyKeySigner(match &self.keys {
            #[cfg(feature = "ecdsa")]
            Keys::P256(keys) => Signer::P256(keys.signer(algorithm, rng)?),
            #[cfg(feature = "ecdsa")]
            Keys::P384(keys) => Signer::P384(keys.signer(algorithm, rng)?),
            #[cfg(feature = "ecdsa")]
            Keys::P521(keys) => Signer::P521(keys.signer(algorithm, rng)?),
            #[cfg(feature = "ecdsa")]
            Keys::Secp256K1(keys) => Signer::Secp256K1(keys.signer(algorithm, rng)?),
            #[cfg(feature = "ecdsa")]
            Keys::Bp256r1(keys) => Signer::Bp256r1(keys.signer(algorithm, rng)?),
            #[cfg(feature = "ecdsa")]
            Keys::Bp384r1(keys) => Signer::Bp384r1(keys.signer(algorithm, rng)?),
            #[cfg(feature = "ecdsa")]
            Keys::Bp512r1(keys) => Signer::Bp512r1(keys.signer(algorithm, rng)?),
            #[cfg(feature = "eddsa")]
            Keys::Ed25519(key) if names::<Ed25519, 64>(algorithm) => {
                Signer::Ed25519(OneShotKeySigner::new(key, scratch))
            }
            #[cfg(feature = "eddsa")]
            Keys::Ed448(key) if names::<Ed448, 114>(algorithm) => {
                Signer::Ed448(OneShotKeySigner::new(key, scratch))
            }
            #[cfg(feature = "mldsa")]
            Keys::MlDsa44(key) if names::<MLDSA44, MLDSA44_SIG_LEN>(algorithm) => {
                Signer::MlDsa44(KeySigner::new(key, rng)?)
            }
            #[cfg(feature = "mldsa")]
            Keys::MlDsa65(key) if names::<MLDSA65, MLDSA65_SIG_LEN>(algorithm) => {
                Signer::MlDsa65(KeySigner::new(key, rng)?)
            }
            #[cfg(feature = "mldsa")]
            Keys::MlDsa87(key) if names::<MLDSA87, MLDSA87_SIG_LEN>(algorithm) => {
                Signer::MlDsa87(KeySigner::new(key, rng)?)
            }
            #[cfg(feature = "rsa")]
            Keys::Rsa2048(keys) => Signer::Rsa2048(keys.signer(algorithm, rng)?),
            #[cfg(feature = "rsa")]
            Keys::Rsa3072(keys) => Signer::Rsa3072(keys.signer(algorithm, rng)?),
            #[cfg(feature = "rsa")]
            Keys::Rsa4096(keys) => Signer::Rsa4096(keys.signer(algorithm, rng)?),
            #[cfg(any(feature = "eddsa", feature = "mldsa"))]
            _ => return Err(PkixError::AlgorithmMismatch),
        }))
    }
}

impl crate::operator::PrivateKeyHandle for AnyPrivateKey {
    fn algorithm(&self) -> AlgorithmIdentifier<'static> {
        AnyPrivateKey::algorithm(self)
    }

    fn max_signature_len(&self) -> usize {
        match &self.keys {
            #[cfg(feature = "ecdsa")]
            Keys::P256(keys) => keys.max_signature_len(),
            #[cfg(feature = "ecdsa")]
            Keys::P384(keys) => keys.max_signature_len(),
            #[cfg(feature = "ecdsa")]
            Keys::P521(keys) => keys.max_signature_len(),
            #[cfg(feature = "ecdsa")]
            Keys::Secp256K1(keys) => keys.max_signature_len(),
            #[cfg(feature = "ecdsa")]
            Keys::Bp256r1(keys) => keys.max_signature_len(),
            #[cfg(feature = "ecdsa")]
            Keys::Bp384r1(keys) => keys.max_signature_len(),
            #[cfg(feature = "ecdsa")]
            Keys::Bp512r1(keys) => keys.max_signature_len(),
            #[cfg(feature = "eddsa")]
            Keys::Ed25519(_) => 64,
            #[cfg(feature = "eddsa")]
            Keys::Ed448(_) => 114,
            #[cfg(feature = "mldsa")]
            Keys::MlDsa44(_) => MLDSA44_SIG_LEN,
            #[cfg(feature = "mldsa")]
            Keys::MlDsa65(_) => MLDSA65_SIG_LEN,
            #[cfg(feature = "mldsa")]
            Keys::MlDsa87(_) => MLDSA87_SIG_LEN,
            // An RSA signature is as long as the modulus.
            #[cfg(feature = "rsa")]
            Keys::Rsa2048(_) => 256,
            #[cfg(feature = "rsa")]
            Keys::Rsa3072(_) => 384,
            #[cfg(feature = "rsa")]
            Keys::Rsa4096(_) => 512,
        }
    }

    fn sign_out(
        &self,
        algorithm: &AlgorithmIdentifier<'_>,
        rng: &mut dyn RNG,
        message: &[u8],
        signature: &mut [u8],
    ) -> Result<usize, PkixError> {
        // An Edwards-curve key signs the message where it is; its signer would gather it.
        #[cfg(feature = "eddsa")]
        {
            use bouncycastle_core::signature_key::DeterministicOneShotSigningKey;
            match &self.keys {
                Keys::Ed25519(key) if names::<Ed25519, 64>(algorithm) => {
                    let mut value = [0u8; 64];
                    key.sign_deterministic_out(message, Ed25519::no_context(), &mut value)?;
                    return Ed25519::signature_value_out(&value, signature);
                }
                Keys::Ed448(key) if names::<Ed448, 114>(algorithm) => {
                    let mut value = [0u8; 114];
                    key.sign_deterministic_out(message, Ed448::no_context(), &mut value)?;
                    return Ed448::signature_value_out(&value, signature);
                }
                Keys::Ed25519(_) | Keys::Ed448(_) => return Err(PkixError::AlgorithmMismatch),
                _ => {}
            }
        }
        let mut signer = self.signer(algorithm, rng, &mut [])?;
        signer.do_update(message);
        signer.do_final_out(signature)
    }
}

impl crate::operator::StreamingPrivateKeyHandle for AnyPrivateKey {
    type Signer<'k> = AnyKeySigner<'k>;

    fn signer<'k>(
        &'k self,
        algorithm: &AlgorithmIdentifier<'_>,
        rng: &'k mut dyn RNG,
        scratch: &'k mut [u8],
    ) -> Result<AnyKeySigner<'k>, PkixError> {
        AnyPrivateKey::signer(self, algorithm, rng, scratch)
    }
}

/// As the key's own type prints it: the type and an identifier of the public key, nothing
/// of the private key. An EC key prints as its SHA-256 form and an RSA key as its
/// RSASSA-PKCS1-v1_5 with SHA-256 form.
impl core::fmt::Debug for AnyPrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match &self.keys {
            #[cfg(feature = "ecdsa")]
            Keys::P256(keys) => keys.sha256.fmt(f),
            #[cfg(feature = "ecdsa")]
            Keys::P384(keys) => keys.sha256.fmt(f),
            #[cfg(feature = "ecdsa")]
            Keys::P521(keys) => keys.sha256.fmt(f),
            #[cfg(feature = "ecdsa")]
            Keys::Secp256K1(keys) => keys.sha256.fmt(f),
            #[cfg(feature = "ecdsa")]
            Keys::Bp256r1(keys) => keys.sha256.fmt(f),
            #[cfg(feature = "ecdsa")]
            Keys::Bp384r1(keys) => keys.sha256.fmt(f),
            #[cfg(feature = "ecdsa")]
            Keys::Bp512r1(keys) => keys.sha256.fmt(f),
            #[cfg(feature = "eddsa")]
            Keys::Ed25519(key) => key.fmt(f),
            #[cfg(feature = "eddsa")]
            Keys::Ed448(key) => key.fmt(f),
            #[cfg(feature = "mldsa")]
            Keys::MlDsa44(key) => key.fmt(f),
            #[cfg(feature = "mldsa")]
            Keys::MlDsa65(key) => key.fmt(f),
            #[cfg(feature = "mldsa")]
            Keys::MlDsa87(key) => key.fmt(f),
            #[cfg(feature = "rsa")]
            Keys::Rsa2048(keys) => keys.pkcs1_sha256.fmt(f),
            #[cfg(feature = "rsa")]
            Keys::Rsa3072(keys) => keys.pkcs1_sha256.fmt(f),
            #[cfg(feature = "rsa")]
            Keys::Rsa4096(keys) => keys.pkcs1_sha256.fmt(f),
        }
    }
}
