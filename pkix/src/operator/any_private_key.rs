//! A private key read from a `PrivateKeyInfo` whose type is known only when it is read, and
//! its signer under an algorithm chosen at run time.

// With SLH-DSA keys alone there is one kind of key, no verifier that takes its value at
// the end and no signer over a digest, so what serves the other families is unused.
#![cfg_attr(
    not(any(feature = "ecdsa", feature = "mldsa", feature = "rsa")),
    allow(dead_code, irrefutable_let_patterns, unreachable_code, unused_imports, unused_variables)
)]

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
#[cfg(feature = "sm2")]
use bouncycastle_ec::sm2::{SIG_LEN as SM2_SIG_LEN, SM2, SM2PrivateKey};
#[cfg(feature = "ecdsa")]
use bouncycastle_ec::{Bp256r1, Bp384r1, Bp512r1, P256, P384, P521, Secp256K1};
#[cfg(feature = "rsa")]
use bouncycastle_modexp::rsa::{
    Conventional, RSA2048, RSA3072, RSA4096, RSADeterministicSignatureAlgorithm, RSAPrivateKey,
    RSARandomizedSignatureAlgorithm, RSASSA_PKCS1_v1_5, RSASSA_PSS, RSASigningSize, RSASize,
};
#[cfg(feature = "mldsa")]
use bouncycastle_pqc::mldsa::{
    MLDSA44, MLDSA44_SIG_LEN, MLDSA44PrivateKey, MLDSA65, MLDSA65_SIG_LEN, MLDSA65PrivateKey,
    MLDSA87, MLDSA87_SIG_LEN, MLDSA87PrivateKey,
};

use bouncycastle_core::traits::RNG;

use crate::PKIXError;
#[cfg(feature = "rsa")]
use crate::operator::DeterministicKeySigner;
#[cfg(any(feature = "ecdsa", feature = "mldsa", feature = "rsa"))]
use crate::operator::KeySigner;
#[cfg(feature = "eddsa")]
use crate::operator::OneShotKeySigner;
use crate::operator::named_signature::NamedSignature;
#[cfg(feature = "slhdsa")]
use crate::operator::slhdsa::AnySLHDSAPrivateKey;
use crate::operator::{ContentSigner, MAX_DIGEST_LEN, PKIXSignatureAlgorithm};
#[cfg(feature = "slhdsa")]
use crate::operator::{HandleSigner, PrivateKeyHandle};
use crate::pkcs::PrivateKeyInfo;
#[cfg(any(feature = "ecdsa", feature = "rsa"))]
use crate::x509::AlgorithmParameters;
#[cfg(feature = "ecdsa")]
use crate::x509::algorithms::NamedCurve;
use crate::x509::{AlgorithmIdentifier, oid};

/// `signer`'s final call. Never inlined: a final that held each signer's own would be as
/// deep as their sum, whichever signer it was.
#[inline(never)]
fn finish<S: ContentSigner>(signer: S, out: &mut [u8]) -> Result<usize, PKIXError> {
    signer.do_final_out(out)
}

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

    fn do_final_out(self, out: &mut [u8]) -> Result<usize, PKIXError> {
        match self {
            Either::Left(signer) => finish(signer, out),
            Either::Right(signer) => finish(signer, out),
        }
    }

    fn digest_algorithm_identifier(&self) -> Result<AlgorithmIdentifier<'static>, PKIXError> {
        match self {
            Either::Left(signer) => signer.digest_algorithm_identifier(),
            Either::Right(signer) => signer.digest_algorithm_identifier(),
        }
    }

    fn content_digest_out(
        &self,
        content: &[u8],
        out: &mut [u8; MAX_DIGEST_LEN],
    ) -> Result<usize, PKIXError> {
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
fn names<A: PKIXSignatureAlgorithm<SIG_LEN>, const SIG_LEN: usize>(
    algorithm: &AlgorithmIdentifier<'_>,
) -> bool {
    *algorithm == A::algorithm_identifier()
}

#[cfg(feature = "ecdsa")]
/// An EC key on `C`, typed under SHA-256: an ECDSA key type names its hash, which a
/// `PrivateKeyInfo` does not, and the key hands out its signer under each hash.
type EcKey<C> = ECDSAPrivateKey<C, SHA256>;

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
/// The longest signature value of a key on `C`, which the curve fixes and the hash does
/// not change.
fn ec_max_signature_len<C, const SIG_LEN: usize>(_key: &EcKey<C>) -> usize
where
    C: NamedCurve + ECDSACurve + Curve<Signature = [u8; SIG_LEN]>,
{
    <ECDSA<C, SHA256> as PKIXSignatureAlgorithm<SIG_LEN>>::MAX_SIGNATURE_VALUE_LEN
}

#[cfg(feature = "ecdsa")]
fn ec_signer<'k, C, const SIG_LEN: usize>(
    key: &'k EcKey<C>,
    algorithm: &AlgorithmIdentifier<'_>,
    rng: &mut dyn RNG,
) -> Result<EcSigner<'k, C, SIG_LEN>, PKIXError>
where
    C: NamedCurve + ECDSACurve + Curve<Signature = [u8; SIG_LEN]>,
{
    Ok(if names::<ECDSA<C, SHA224>, SIG_LEN>(algorithm) {
        Either::Left(Either::Left(KeySigner::from_signer(key.create_signer_with_hash(rng)?)))
    } else if names::<ECDSA<C, SHA256>, SIG_LEN>(algorithm) {
        Either::Left(Either::Right(KeySigner::new(key, rng)?))
    } else if names::<ECDSA<C, SHA384>, SIG_LEN>(algorithm) {
        Either::Right(Either::Left(KeySigner::from_signer(key.create_signer_with_hash(rng)?)))
    } else if names::<ECDSA<C, SHA512>, SIG_LEN>(algorithm) {
        Either::Right(Either::Right(KeySigner::from_signer(key.create_signer_with_hash(rng)?)))
    } else {
        return Err(PKIXError::AlgorithmMismatch);
    })
}

#[cfg(feature = "rsa")]
type Pkcs1<K, H> = RSASSA_PKCS1_v1_5<K, H>;
#[cfg(feature = "rsa")]
type Pss<K, H> = RSASSA_PSS<K, H, Conventional>;

#[cfg(feature = "rsa")]
/// An RSA key of size `K`, typed under RSASSA-PKCS1-v1_5 with SHA-256: an RSA key type
/// names its scheme and hash, which an `rsaEncryption` key does not. Its components are
/// the key under every scheme.
type RsaKey<K> = RSAPrivateKey<Pkcs1<K, SHA256>>;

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
/// The signer of an RSA key under `algorithm`: RSASSA-PKCS1-v1_5 or RSASSA-PSS with MGF1
/// over the message hash and a salt of its length, each over SHA-224, SHA-256, SHA-384 and
/// SHA-512. The key hands each out as the key of that algorithm would.
#[inline(never)]
fn rsa_signer<'k, K, const SIG_LEN: usize>(
    key: &'k RsaKey<K>,
    algorithm: &AlgorithmIdentifier<'_>,
    rng: &mut dyn RNG,
) -> Result<RsaSigner<'k, K, SIG_LEN>, PKIXError>
where
    K: RSASigningSize + RSASize<Modulus = [u8; SIG_LEN]>,
{
    // Never inlined, either of them: this frame would otherwise hold what making a signer
    // takes once for each algorithm, whichever is asked for.
    #[inline(never)]
    fn pkcs1<'k, K, H, const SIG_LEN: usize>(
        key: &'k RsaKey<K>,
    ) -> Result<RsaPkcs1Signer<'k, K, H, SIG_LEN>, PKIXError>
    where
        K: RSASigningSize + RSASize<Modulus = [u8; SIG_LEN]>,
        Pkcs1<K, H>: PKIXSignatureAlgorithm<SIG_LEN> + RSADeterministicSignatureAlgorithm<Size = K>,
    {
        Ok(DeterministicKeySigner::from_signer(key.create_signer_deterministic_with_algorithm()?))
    }
    #[inline(never)]
    fn pss<'k, K, H, const SIG_LEN: usize>(
        key: &'k RsaKey<K>,
        rng: &mut dyn RNG,
    ) -> Result<RsaPssSigner<'k, K, H, SIG_LEN>, PKIXError>
    where
        K: RSASigningSize + RSASize<Modulus = [u8; SIG_LEN]>,
        Pss<K, H>: PKIXSignatureAlgorithm<SIG_LEN> + RSARandomizedSignatureAlgorithm<Size = K>,
    {
        Ok(KeySigner::from_signer(key.create_signer_with_algorithm(rng)?))
    }
    Ok(if names::<Pkcs1<K, SHA224>, SIG_LEN>(algorithm) {
        Either::Left(Either::Left(Either::Left(pkcs1(key)?)))
    } else if names::<Pkcs1<K, SHA256>, SIG_LEN>(algorithm) {
        Either::Left(Either::Left(Either::Right(pkcs1(key)?)))
    } else if names::<Pkcs1<K, SHA384>, SIG_LEN>(algorithm) {
        Either::Left(Either::Right(Either::Left(pkcs1(key)?)))
    } else if names::<Pkcs1<K, SHA512>, SIG_LEN>(algorithm) {
        Either::Left(Either::Right(Either::Right(pkcs1(key)?)))
    } else if names::<Pss<K, SHA224>, SIG_LEN>(algorithm) {
        Either::Right(Either::Left(Either::Left(pss(key, rng)?)))
    } else if names::<Pss<K, SHA256>, SIG_LEN>(algorithm) {
        Either::Right(Either::Left(Either::Right(pss(key, rng)?)))
    } else if names::<Pss<K, SHA384>, SIG_LEN>(algorithm) {
        Either::Right(Either::Right(Either::Left(pss(key, rng)?)))
    } else if names::<Pss<K, SHA512>, SIG_LEN>(algorithm) {
        Either::Right(Either::Right(Either::Right(pss(key, rng)?)))
    } else {
        return Err(PKIXError::AlgorithmMismatch);
    })
}

// The key, held once. Boxing the large variants would need an allocator.
#[allow(clippy::large_enum_variant)]
enum Keys {
    #[cfg(feature = "ecdsa")]
    P256(EcKey<P256>),
    #[cfg(feature = "ecdsa")]
    P384(EcKey<P384>),
    #[cfg(feature = "ecdsa")]
    P521(EcKey<P521>),
    #[cfg(feature = "ecdsa")]
    Secp256K1(EcKey<Secp256K1>),
    #[cfg(feature = "ecdsa")]
    Bp256r1(EcKey<Bp256r1>),
    #[cfg(feature = "ecdsa")]
    Bp384r1(EcKey<Bp384r1>),
    #[cfg(feature = "ecdsa")]
    Bp512r1(EcKey<Bp512r1>),
    #[cfg(feature = "sm2")]
    SM2(SM2PrivateKey),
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
    Rsa2048(RsaKey<RSA2048>),
    #[cfg(feature = "rsa")]
    Rsa3072(RsaKey<RSA3072>),
    #[cfg(feature = "rsa")]
    Rsa4096(RsaKey<RSA4096>),
    #[cfg(feature = "slhdsa")]
    SlhDsa(AnySLHDSAPrivateKey),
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
    #[cfg(feature = "sm2")]
    SM2(KeySigner<'k, SM2, SM2PrivateKey, SM2_SIG_LEN>),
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
    #[cfg(feature = "slhdsa")]
    SlhDsa(HandleSigner<'k>),
}

/// The [`ContentSigner`] an [`AnyPrivateKey`] hands out.
pub struct AnyKeySigner<'k>(Signer<'k>, NamedSignature);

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
            #[cfg(feature = "sm2")]
            Signer::SM2(signer) => signer.algorithm_identifier(),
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
            #[cfg(feature = "slhdsa")]
            Signer::SlhDsa(signer) => signer.algorithm_identifier(),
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
            #[cfg(feature = "sm2")]
            Signer::SM2(signer) => signer.max_signature_value_len(),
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
            #[cfg(feature = "slhdsa")]
            Signer::SlhDsa(signer) => signer.max_signature_value_len(),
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
            #[cfg(feature = "sm2")]
            Signer::SM2(signer) => signer.do_update(data),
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
            #[cfg(feature = "slhdsa")]
            Signer::SlhDsa(signer) => signer.do_update(data),
        }
    }

    fn do_final_out(self, out: &mut [u8]) -> Result<usize, PKIXError> {
        match self.0 {
            #[cfg(feature = "ecdsa")]
            Signer::P256(signer) => finish(signer, out),
            #[cfg(feature = "ecdsa")]
            Signer::P384(signer) => finish(signer, out),
            #[cfg(feature = "ecdsa")]
            Signer::P521(signer) => finish(signer, out),
            #[cfg(feature = "ecdsa")]
            Signer::Secp256K1(signer) => finish(signer, out),
            #[cfg(feature = "ecdsa")]
            Signer::Bp256r1(signer) => finish(signer, out),
            #[cfg(feature = "ecdsa")]
            Signer::Bp384r1(signer) => finish(signer, out),
            #[cfg(feature = "ecdsa")]
            Signer::Bp512r1(signer) => finish(signer, out),
            #[cfg(feature = "sm2")]
            Signer::SM2(signer) => finish(signer, out),
            #[cfg(feature = "eddsa")]
            Signer::Ed25519(signer) => finish(signer, out),
            #[cfg(feature = "eddsa")]
            Signer::Ed448(signer) => finish(signer, out),
            #[cfg(feature = "mldsa")]
            Signer::MlDsa44(signer) => finish(signer, out),
            #[cfg(feature = "mldsa")]
            Signer::MlDsa65(signer) => finish(signer, out),
            #[cfg(feature = "mldsa")]
            Signer::MlDsa87(signer) => finish(signer, out),
            #[cfg(feature = "rsa")]
            Signer::Rsa2048(signer) => finish(signer, out),
            #[cfg(feature = "rsa")]
            Signer::Rsa3072(signer) => finish(signer, out),
            #[cfg(feature = "rsa")]
            Signer::Rsa4096(signer) => finish(signer, out),
            #[cfg(feature = "slhdsa")]
            Signer::SlhDsa(signer) => finish(signer, out),
        }
    }

    fn digest_algorithm_identifier(&self) -> Result<AlgorithmIdentifier<'static>, PKIXError> {
        self.1.digest_algorithm_identifier()
    }

    fn content_digest_out(
        &self,
        content: &[u8],
        out: &mut [u8; MAX_DIGEST_LEN],
    ) -> Result<usize, PKIXError> {
        Ok(self.1.content_digest_out(content, out))
    }
}

/// Where a constructor puts the key it reads. `put` reads a key of one type and is never
/// inlined, so that the key on its way is in a frame of its own: a constructor's frame
/// then holds no key, where it would otherwise hold one of every type it reads.
trait Place {
    /// What the constructor returns.
    type Placed;

    /// The key `read` gives, as `wrap` makes it one of [`Keys`], put in its place.
    fn put<K>(
        self,
        read: impl FnOnce() -> Result<K, PKIXError>,
        wrap: impl FnOnce(K) -> Keys,
    ) -> Result<Self::Placed, PKIXError>;
}

/// The key returned by value.
struct ByValue;

impl Place for ByValue {
    type Placed = AnyPrivateKey;

    #[inline(never)]
    fn put<K>(
        self,
        read: impl FnOnce() -> Result<K, PKIXError>,
        wrap: impl FnOnce(K) -> Keys,
    ) -> Result<AnyPrivateKey, PKIXError> {
        Ok(AnyPrivateKey { keys: wrap(read()?) })
    }
}

/// The key in a `Box`.
#[cfg(feature = "alloc")]
struct Boxed;

#[cfg(feature = "alloc")]
impl Place for Boxed {
    type Placed = alloc::boxed::Box<AnyPrivateKey>;

    #[inline(never)]
    fn put<K>(
        self,
        read: impl FnOnce() -> Result<K, PKIXError>,
        wrap: impl FnOnce(K) -> Keys,
    ) -> Result<alloc::boxed::Box<AnyPrivateKey>, PKIXError> {
        // Allocated first, for the key to be written where it will lie: `Box::new` of the
        // value has it made in this frame, at its full size, and copied.
        let place = alloc::boxed::Box::new_uninit();
        Ok(alloc::boxed::Box::write(place, AnyPrivateKey { keys: wrap(read()?) }))
    }
}

/// The key in a place the caller holds.
struct InPlace<'a>(&'a mut Option<AnyPrivateKey>);

impl<'a> Place for InPlace<'a> {
    type Placed = &'a mut AnyPrivateKey;

    #[inline(never)]
    fn put<K>(
        self,
        read: impl FnOnce() -> Result<K, PKIXError>,
        wrap: impl FnOnce(K) -> Keys,
    ) -> Result<&'a mut AnyPrivateKey, PKIXError> {
        Ok(self.0.insert(AnyPrivateKey { keys: wrap(read()?) }))
    }
}

/// A private key read from a `PrivateKeyInfo`, its type taken from the algorithm identifier
/// when it is read, for a signer that does not know its key's algorithm in advance: one
/// whose key comes out of a PKCS #12 file, say. A caller that does know names the key type
/// ([`PrivateKeyInfo::key`]) and uses [`KeySigner`], which links only that algorithm.
///
/// What is read follows the crate's `ecdsa`, `eddsa`, `mldsa`, `rsa`, `slhdsa` and `sm2`
/// features:
/// - EC keys on P-256, P-384, P-521, secp256k1 and the brainpool r1 curves of 256, 384 and
///   512 bits, which sign ECDSA with SHA-224, SHA-256, SHA-384 or SHA-512.
/// - EC keys on the SM2 curve, which sign SM2 with SM3 under
///   `operator::sm2::DEFAULT_SIGNER_ID`; a key that is to sign under another identifier
///   is read as an `SM2PrivateKey` and held in an `operator::sm2::SM2PrivateKeyHandle`.
/// - Ed25519 and Ed448 keys.
/// - ML-DSA-44, -65 and -87 keys.
/// - `rsaEncryption` keys of 2048, 3072 and 4096 bits, which sign RSASSA-PKCS1-v1_5 or
///   RSASSA-PSS (MGF1 over the message hash, a salt of its length) with one of the same
///   four hashes.
/// - SLH-DSA keys of the twelve parameter sets, which sign in the pure, hedged form.
///
/// # 🚨 Security Considerations 🚨
/// The key is held once and wiped when it is dropped.
///
/// The value is as large as the largest key the crate's features let it hold, whichever
/// key it holds: some 24 kB with the `mldsa` feature, an expanded ML-DSA-87 key, and
/// 1.8 kB with `rsa` and not `mldsa`, an RSA-4096 key.
/// [`from_private_key_info`](Self::from_private_key_info) returns it by value, and a caller
/// that moves it leaves copies behind that nothing wipes:
/// `from_private_key_info_boxed` (feature `alloc`) and
/// [`from_private_key_info_out`](Self::from_private_key_info_out) put it where it is to
/// stay. All three have the key from its type's reader by value and move it to where it is
/// held, so up to two copies of the key itself, at its own size, may be left in the stack
/// the constructor used.
///
/// [`KeySigner`]: crate::operator::KeySigner
pub struct AnyPrivateKey {
    keys: Keys,
}

impl AnyPrivateKey {
    /// The key in `info`, read as its key type's
    /// [`PKCS8PrivateKey`](crate::pkcs::algorithms::PKCS8PrivateKey) reads it.
    ///
    /// # Errors
    /// [`PKIXError::UnsupportedKeyAlgorithm`] if the algorithm, curve or RSA modulus size is
    /// not one of those listed, and otherwise as the key type's reading.
    pub fn from_private_key_info(info: &PrivateKeyInfo<'_>) -> Result<Self, PKIXError> {
        Self::read(info, ByValue)
    }

    /// As [`from_private_key_info`](Self::from_private_key_info), the key in a `Box`.
    ///
    /// # Errors
    /// As [`from_private_key_info`](Self::from_private_key_info).
    #[cfg(feature = "alloc")]
    pub fn from_private_key_info_boxed(
        info: &PrivateKeyInfo<'_>,
    ) -> Result<alloc::boxed::Box<Self>, PKIXError> {
        Self::read(info, Boxed)
    }

    /// As [`from_private_key_info`](Self::from_private_key_info), the key put in `out`, a
    /// place the caller holds, and returned as it lies there. What `out` held is dropped
    /// first, and on an error it is left `None`.
    ///
    /// # Errors
    /// As [`from_private_key_info`](Self::from_private_key_info).
    pub fn from_private_key_info_out<'a>(
        info: &PrivateKeyInfo<'_>,
        out: &'a mut Option<Self>,
    ) -> Result<&'a mut Self, PKIXError> {
        *out = None;
        Self::read(info, InPlace(out))
    }

    /// The key in `info`, put where `place` puts it.
    fn read<P: Place>(info: &PrivateKeyInfo<'_>, place: P) -> Result<P::Placed, PKIXError> {
        let algorithm = &info.private_key_algorithm.algorithm;
        #[cfg(feature = "ecdsa")]
        if *algorithm == oid::ID_EC_PUBLIC_KEY {
            let Some(AlgorithmParameters::OID(curve)) = &info.private_key_algorithm.parameters
            else {
                // Explicit or implicit parameters: not a curve that is listed.
                return Err(PKIXError::UnsupportedKeyAlgorithm);
            };
            #[cfg(feature = "sm2")]
            if *curve == oid::SM2P256V1 {
                return place.put(|| info.key(), Keys::SM2);
            }
            return if *curve == P256::OID {
                place.put(|| info.key(), Keys::P256)
            } else if *curve == P384::OID {
                place.put(|| info.key(), Keys::P384)
            } else if *curve == P521::OID {
                place.put(|| info.key(), Keys::P521)
            } else if *curve == Secp256K1::OID {
                place.put(|| info.key(), Keys::Secp256K1)
            } else if *curve == Bp256r1::OID {
                place.put(|| info.key(), Keys::Bp256r1)
            } else if *curve == Bp384r1::OID {
                place.put(|| info.key(), Keys::Bp384r1)
            } else if *curve == Bp512r1::OID {
                place.put(|| info.key(), Keys::Bp512r1)
            } else {
                Err(PKIXError::UnsupportedKeyAlgorithm)
            };
        }
        #[cfg(feature = "eddsa")]
        {
            if *algorithm == oid::ID_ED25519 {
                return place.put(|| info.key(), Keys::Ed25519);
            }
            if *algorithm == oid::ID_ED448 {
                return place.put(|| info.key(), Keys::Ed448);
            }
        }
        #[cfg(feature = "mldsa")]
        {
            if *algorithm == oid::ID_ML_DSA_44 {
                return place.put(|| info.key(), Keys::MlDsa44);
            }
            if *algorithm == oid::ID_ML_DSA_65 {
                return place.put(|| info.key(), Keys::MlDsa65);
            }
            if *algorithm == oid::ID_ML_DSA_87 {
                return place.put(|| info.key(), Keys::MlDsa87);
            }
        }
        #[cfg(feature = "slhdsa")]
        if let Some(key) = AnySLHDSAPrivateKey::from_private_key_info(info) {
            return place.put(|| key, Keys::SlhDsa);
        }
        #[cfg(feature = "rsa")]
        if *algorithm == oid::RSA_ENCRYPTION {
            return match crate::pkcs::algorithms::rsa_modulus_len(info)? {
                256 => place.put(|| info.key(), Keys::Rsa2048),
                384 => place.put(|| info.key(), Keys::Rsa3072),
                512 => place.put(|| info.key(), Keys::Rsa4096),
                _ => Err(PKIXError::UnsupportedKeyAlgorithm),
            };
        }
        Err(PKIXError::UnsupportedKeyAlgorithm)
    }

    /// The key's algorithm, as its `PrivateKeyInfo` and its certificate carry it.
    pub fn algorithm(&self) -> AlgorithmIdentifier<'static> {
        #[cfg(feature = "ecdsa")]
        fn ec<C: NamedCurve>() -> AlgorithmIdentifier<'static> {
            AlgorithmIdentifier {
                algorithm: oid::ID_EC_PUBLIC_KEY,
                parameters: Some(AlgorithmParameters::OID(C::OID)),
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
            #[cfg(feature = "sm2")]
            Keys::SM2(_) => AlgorithmIdentifier {
                algorithm: oid::ID_EC_PUBLIC_KEY,
                parameters: Some(AlgorithmParameters::OID(oid::SM2P256V1)),
            },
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
            #[cfg(feature = "slhdsa")]
            Keys::SlhDsa(key) => key.algorithm(),
        }
    }

    /// The key's signer under `algorithm`, a signature algorithm identifier as the signer
    /// will write it, drawing from `rng` what the algorithm needs.
    ///
    /// `scratch` is for an Ed25519, an Ed448 or an SLH-DSA key, whose signature is over the
    /// whole of what is signed and not a digest of it: the signer gathers it there, and
    /// reports what it needed from its final call if that was more
    /// ([`OneShotKeySigner`](crate::operator::OneShotKeySigner)). No other key uses it,
    /// and it may be empty for one.
    ///
    /// # Errors
    /// [`PKIXError::AlgorithmMismatch`] if the key does not sign under `algorithm`, and
    /// [`PKIXError::Signature`] if it refuses to make a signer.
    pub fn signer<'k>(
        &'k self,
        algorithm: &AlgorithmIdentifier<'_>,
        rng: &'k mut dyn RNG,
        scratch: &'k mut [u8],
    ) -> Result<AnyKeySigner<'k>, PKIXError> {
        let _ = &scratch;
        let named = NamedSignature::of(algorithm).ok_or(PKIXError::AlgorithmMismatch)?;
        let signer = match &self.keys {
            #[cfg(feature = "ecdsa")]
            Keys::P256(key) => Signer::P256(ec_signer(key, algorithm, rng)?),
            #[cfg(feature = "ecdsa")]
            Keys::P384(key) => Signer::P384(ec_signer(key, algorithm, rng)?),
            #[cfg(feature = "ecdsa")]
            Keys::P521(key) => Signer::P521(ec_signer(key, algorithm, rng)?),
            #[cfg(feature = "ecdsa")]
            Keys::Secp256K1(key) => Signer::Secp256K1(ec_signer(key, algorithm, rng)?),
            #[cfg(feature = "ecdsa")]
            Keys::Bp256r1(key) => Signer::Bp256r1(ec_signer(key, algorithm, rng)?),
            #[cfg(feature = "ecdsa")]
            Keys::Bp384r1(key) => Signer::Bp384r1(ec_signer(key, algorithm, rng)?),
            #[cfg(feature = "ecdsa")]
            Keys::Bp512r1(key) => Signer::Bp512r1(ec_signer(key, algorithm, rng)?),
            #[cfg(feature = "sm2")]
            Keys::SM2(key) if names::<SM2, SM2_SIG_LEN>(algorithm) => {
                Signer::SM2(KeySigner::new(key, rng)?)
            }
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
            Keys::Rsa2048(key) => Signer::Rsa2048(rsa_signer(key, algorithm, rng)?),
            #[cfg(feature = "rsa")]
            Keys::Rsa3072(key) => Signer::Rsa3072(rsa_signer(key, algorithm, rng)?),
            #[cfg(feature = "rsa")]
            Keys::Rsa4096(key) => Signer::Rsa4096(rsa_signer(key, algorithm, rng)?),
            #[cfg(feature = "slhdsa")]
            Keys::SlhDsa(key) if *algorithm == key.algorithm() => {
                Signer::SlhDsa(HandleSigner::new(key, algorithm, rng, scratch)?)
            }
            #[cfg(any(feature = "eddsa", feature = "mldsa", feature = "slhdsa", feature = "sm2"))]
            _ => return Err(PKIXError::AlgorithmMismatch),
        };
        Ok(AnyKeySigner(signer, named))
    }
}

impl crate::operator::PrivateKeyHandle for AnyPrivateKey {
    fn algorithm(&self) -> AlgorithmIdentifier<'static> {
        AnyPrivateKey::algorithm(self)
    }

    fn max_signature_len(&self) -> usize {
        match &self.keys {
            #[cfg(feature = "ecdsa")]
            Keys::P256(key) => ec_max_signature_len(key),
            #[cfg(feature = "ecdsa")]
            Keys::P384(key) => ec_max_signature_len(key),
            #[cfg(feature = "ecdsa")]
            Keys::P521(key) => ec_max_signature_len(key),
            #[cfg(feature = "ecdsa")]
            Keys::Secp256K1(key) => ec_max_signature_len(key),
            #[cfg(feature = "ecdsa")]
            Keys::Bp256r1(key) => ec_max_signature_len(key),
            #[cfg(feature = "ecdsa")]
            Keys::Bp384r1(key) => ec_max_signature_len(key),
            #[cfg(feature = "ecdsa")]
            Keys::Bp512r1(key) => ec_max_signature_len(key),
            #[cfg(feature = "sm2")]
            Keys::SM2(_) => <SM2 as PKIXSignatureAlgorithm<SM2_SIG_LEN>>::MAX_SIGNATURE_VALUE_LEN,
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
            #[cfg(feature = "slhdsa")]
            Keys::SlhDsa(key) => key.max_signature_len(),
        }
    }

    fn sign_out(
        &self,
        message: &[u8],
        algorithm: &AlgorithmIdentifier<'_>,
        rng: &mut dyn RNG,
        signature: &mut [u8],
    ) -> Result<usize, PKIXError> {
        // An Edwards-curve key signs the message where it is; its signer would gather it.
        #[cfg(feature = "eddsa")]
        {
            use crate::operator::signer::value_out;
            use bouncycastle_core::signature_key::DeterministicOneShotSigningKey;
            match &self.keys {
                Keys::Ed25519(key) if names::<Ed25519, 64>(algorithm) => {
                    return value_out::<Ed25519, 64>(signature, |value| {
                        key.sign_deterministic_out(message, Ed25519::no_context(), value)?;
                        Ok(())
                    });
                }
                Keys::Ed448(key) if names::<Ed448, 114>(algorithm) => {
                    return value_out::<Ed448, 114>(signature, |value| {
                        key.sign_deterministic_out(message, Ed448::no_context(), value)?;
                        Ok(())
                    });
                }
                Keys::Ed25519(_) | Keys::Ed448(_) => return Err(PKIXError::AlgorithmMismatch),
                _ => {}
            }
        }
        // An SLH-DSA key likewise, and into `signature` itself.
        #[cfg(feature = "slhdsa")]
        if let Keys::SlhDsa(key) = &self.keys {
            return key.sign_out(message, algorithm, rng, signature);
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
    ) -> Result<AnyKeySigner<'k>, PKIXError> {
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
            Keys::P256(key) => key.fmt(f),
            #[cfg(feature = "ecdsa")]
            Keys::P384(key) => key.fmt(f),
            #[cfg(feature = "ecdsa")]
            Keys::P521(key) => key.fmt(f),
            #[cfg(feature = "ecdsa")]
            Keys::Secp256K1(key) => key.fmt(f),
            #[cfg(feature = "ecdsa")]
            Keys::Bp256r1(key) => key.fmt(f),
            #[cfg(feature = "ecdsa")]
            Keys::Bp384r1(key) => key.fmt(f),
            #[cfg(feature = "ecdsa")]
            Keys::Bp512r1(key) => key.fmt(f),
            #[cfg(feature = "sm2")]
            Keys::SM2(key) => key.fmt(f),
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
            Keys::Rsa2048(key) => key.fmt(f),
            #[cfg(feature = "rsa")]
            Keys::Rsa3072(key) => key.fmt(f),
            #[cfg(feature = "rsa")]
            Keys::Rsa4096(key) => key.fmt(f),
            #[cfg(feature = "slhdsa")]
            Keys::SlhDsa(key) => key.fmt(f),
        }
    }
}
