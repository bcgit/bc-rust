//! A verifier provider whose key type is read from a `SubjectPublicKeyInfo` at run time.

// With HSS and SLH-DSA keys alone there is no verifier that takes its value at the end and no
// signer over a digest, so what serves the other families is unused.
#![cfg_attr(
    not(any(feature = "ecdsa", feature = "mldsa", feature = "rsa")),
    allow(dead_code, irrefutable_let_patterns, unreachable_code, unused_imports, unused_variables)
)]

#[cfg(feature = "rsa")]
use bouncycastle_digest::sha1::SHA1;
use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512};
#[cfg(feature = "ecdsa")]
use bouncycastle_ec::curve::Curve;
#[cfg(feature = "ecdsa")]
use bouncycastle_ec::ecdsa::{ECDSA, ECDSACurve, ECDSAPublicKey};
#[cfg(feature = "eddsa")]
use bouncycastle_ec::ed448::Ed448PublicKey;
#[cfg(feature = "eddsa")]
use bouncycastle_ec::ed25519::Ed25519PublicKey;
#[cfg(feature = "sm2")]
use bouncycastle_ec::sm2::{SIG_LEN as SM2_SIG_LEN, SM2, SM2PublicKey, SM2SignerId};
#[cfg(feature = "ecdsa")]
use bouncycastle_ec::{Bp256r1, Bp384r1, Bp512r1, P256, P384, P521, Secp256K1};
#[cfg(feature = "rsa")]
use bouncycastle_modexp::rsa::{
    Conventional, RSA2048, RSA3072, RSA4096, RSAPublicKey, RSASSA_PKCS1_v1_5, RSASSA_PSS,
    RSASignatureAlgorithm, RSASize,
};
#[cfg(feature = "lms")]
use bouncycastle_pqc::lms::HSSPublicKey;
#[cfg(feature = "mldsa")]
use bouncycastle_pqc::mldsa::{
    MLDSA44, MLDSA44_SIG_LEN, MLDSA44PublicKey, MLDSA65, MLDSA65_SIG_LEN, MLDSA65PublicKey,
    MLDSA87, MLDSA87_SIG_LEN, MLDSA87PublicKey,
};

#[cfg(feature = "rsa")]
use bouncycastle_core::errors::SignatureError;
#[cfg(feature = "rsa")]
use bouncycastle_core::signature_key::VerifyingKey;
#[cfg(feature = "rsa")]
use bouncycastle_core::traits::SignatureVerifier;

use crate::PKIXError;
use crate::asn1::OID;
#[cfg(feature = "eddsa")]
use crate::operator::eddsa::OneShotKeyVerifier;
#[cfg(feature = "lms")]
use crate::operator::lms::HSSKeyVerifier;
use crate::operator::oid::{ID_SHA1, ID_SHA224, ID_SHA256, ID_SHA384, ID_SHA512};
#[cfg(feature = "slhdsa")]
use crate::operator::slhdsa::{AnySLHDSAPublicKey, AnySLHDSAVerifier};
#[cfg(feature = "sm2")]
use crate::operator::sm2::DEFAULT_SIGNER_ID;
use crate::operator::{
    ContentVerifier, ContentVerifierProvider, KeyOnePassVerifier, MAX_DIGEST_LEN, OnePassVerifier,
    OnePassVerifierProvider, digest_as,
};
#[cfg(feature = "ecdsa")]
use crate::x509::AlgorithmParameters;
#[cfg(feature = "ecdsa")]
use crate::x509::algorithms::NamedCurve;
#[cfg(feature = "rsa")]
use crate::x509::algorithms::rsa_public_components_from_spki;
use crate::x509::{AlgorithmIdentifier, Certificate, SubjectPublicKeyInfo, oid};

/// What an [`AnyKeyVerifierProvider`] accepts of what it could verify: as made, everything
/// but RSA signatures over SHA-1; [`allow_sha1_with_rsa`](Self::allow_sha1_with_rsa) adds
/// those and each other method narrows it.
///
/// ```
/// use bouncycastle_pkix::operator::VerifierPolicy;
/// use bouncycastle_pkix::x509::oid;
///
/// let policy = VerifierPolicy::new()
///     .with_signatures(&[oid::ID_ML_DSA_65, oid::ID_ML_DSA_87, oid::ECDSA_WITH_SHA384])
///     .with_curves(&[oid::SECP384R1])
///     .with_min_rsa_bits(3072);
/// # let _ = policy;
/// ```
#[derive(Clone, Copy, Debug)]
pub struct VerifierPolicy<'a> {
    signatures: Option<&'a [OID<'a>]>,
    curves: Option<&'a [OID<'a>]>,
    min_rsa_bits: usize,
    sha1_with_rsa: bool,
    signed_as_read: bool,
    #[cfg(feature = "sm2")]
    sm2_signer_id: Option<&'a [u8]>,
}

impl<'a> VerifierPolicy<'a> {
    /// The policy that accepts everything the provider serves, less RSA over SHA-1.
    pub const fn new() -> Self {
        VerifierPolicy {
            signatures: None,
            curves: None,
            min_rsa_bits: 0,
            sha1_with_rsa: false,
            signed_as_read: false,
            #[cfg(feature = "sm2")]
            sm2_signer_id: None,
        }
    }

    /// Accepts only the signature algorithms whose identifiers are listed, by the
    /// `algorithm` of the `AlgorithmIdentifier`: `id-RSASSA-PSS` is every RSASSA-PSS, its
    /// hash being a parameter, and a CMS signer under `rsaEncryption` is asked for as the
    /// `sha*WithRSAEncryption` of its digest.
    pub const fn with_signatures(mut self, accepted: &'a [OID<'a>]) -> Self {
        self.signatures = Some(accepted);
        self
    }

    /// Accepts an EC key only on one of the listed named curves. A key of another kind,
    /// an Ed25519, Ed448, HSS, ML-DSA or SLH-DSA key among them, is not an EC key and is not
    /// narrowed.
    pub const fn with_curves(mut self, accepted: &'a [OID<'a>]) -> Self {
        self.curves = Some(accepted);
        self
    }

    /// Accepts an RSA key only if its modulus is at least `bits` long.
    pub const fn with_min_rsa_bits(mut self, bits: usize) -> Self {
        self.min_rsa_bits = bits;
        self
    }

    /// Verifies an SM2 signature under `id` as the signer's identifier, in place of
    /// [`DEFAULT_SIGNER_ID`](crate::operator::sm2::DEFAULT_SIGNER_ID): for certificates
    /// whose issuer signed under another, and for a signature a protocol gives its own
    /// (RFC 8998 Section 3.2.1's for a TLS 1.3 CertificateVerify). One identifier serves
    /// every signature verified under the policy, every certificate of a path among them.
    ///
    /// # Errors
    /// [`PKIXError::Signature`] with a `SignatureError::LengthError` if `id` is longer than
    /// [`MAX_SIGNER_ID_LEN`](crate::operator::sm2::MAX_SIGNER_ID_LEN).
    #[cfg(feature = "sm2")]
    pub const fn sm2_signer_id(mut self, id: &'a [u8]) -> Result<Self, PKIXError> {
        self.sm2_signer_id = match crate::operator::sm2::checked_signer_id(id) {
            Ok(id) => Some(id),
            Err(e) => return Err(e),
        };
        Ok(self)
    }
}

impl VerifierPolicy<'_> {
    /// Also accepts `sha-1WithRSAEncryption`, and with it SHA-1 as the digest of a CMS
    /// signer whose signature is that algorithm: for a signature made when SHA-1 was in
    /// use, whose age something else vouches for (an old time-stamp under a later one, as
    /// in an evidence record). SHA-1 is not collision resistant, so this is not for
    /// signatures of unknown date. [`with_signatures`](Self::with_signatures), if given, has to list
    /// the identifier as well. No other signature takes a SHA-1 digest under it.
    pub const fn allow_sha1_with_rsa(mut self) -> Self {
        self.sha1_with_rsa = true;
        self
    }

    /// Also accepts a signature over a value's encoding as it was read, when that is not
    /// DER and the signature does not verify over its DER form
    /// ([`ContentVerifierProvider::accepts_signed_as_read`]): for certificates, CRLs and
    /// CMS signers whose maker signed what it wrote in another encoding. As
    /// [`AcceptAsRead`](crate::operator::AcceptAsRead) is for any provider, and the way to
    /// ask it of a certification path's validation.
    pub const fn accept_signed_as_read(mut self) -> Self {
        self.signed_as_read = true;
        self
    }
}

impl Default for VerifierPolicy<'_> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(any(feature = "ecdsa", feature = "rsa"))]
/// One of two verifiers.
enum Either<A, B> {
    Left(A),
    Right(B),
}

#[cfg(any(feature = "ecdsa", feature = "rsa"))]
impl<A: OnePassVerifier, B: OnePassVerifier> OnePassVerifier for Either<A, B> {
    fn do_update(&mut self, data: &[u8]) {
        match self {
            Either::Left(verifier) => verifier.do_update(data),
            Either::Right(verifier) => verifier.do_update(data),
        }
    }

    fn do_verify_final(self, value: &[u8]) -> Result<(), PKIXError> {
        match self {
            Either::Left(verifier) => verifier.do_verify_final(value),
            Either::Right(verifier) => verifier.do_verify_final(value),
        }
    }
}

#[cfg(any(feature = "ecdsa", feature = "rsa"))]
/// One of four verifiers.
type Four<A, B, C, D> = Either<Either<A, B>, Either<C, D>>;

/// `key`'s verifier for `algorithm`, or `None` if `algorithm` does not identify `A`.
fn serve<'k, A, K, const SIG_LEN: usize>(
    key: &'k K,
    algorithm: &AlgorithmIdentifier<'_>,
) -> Result<Option<KeyOnePassVerifier<'k, A, K, SIG_LEN>>, PKIXError>
where
    A: crate::operator::PKIXSignatureAlgorithm<SIG_LEN>,
    K: bouncycastle_core::signature_key::VerifyingKey<A, SIG_LEN> + 'k,
{
    match KeyOnePassVerifier::new(key, algorithm) {
        Ok(verifier) => Ok(Some(verifier)),
        Err(PKIXError::AlgorithmMismatch) => Ok(None),
        Err(e) => Err(e),
    }
}

#[cfg(feature = "ecdsa")]
/// An EC key on `C` under each hash ECDSA signs with here: an ECDSA key type names its
/// hash, which a `SubjectPublicKeyInfo` does not, and a verifier borrows its key.
struct EcKeys<C: ECDSACurve> {
    sha224: ECDSAPublicKey<C, SHA224>,
    sha256: ECDSAPublicKey<C, SHA256>,
    sha384: ECDSAPublicKey<C, SHA384>,
    sha512: ECDSAPublicKey<C, SHA512>,
}

#[cfg(feature = "ecdsa")]
type EcKeyVerifier<'k, C, H, const SIG_LEN: usize> =
    KeyOnePassVerifier<'k, ECDSA<C, H>, ECDSAPublicKey<C, H>, SIG_LEN>;
#[cfg(feature = "ecdsa")]
type EcVerifier<'k, C, const SIG_LEN: usize> = Four<
    EcKeyVerifier<'k, C, SHA224, SIG_LEN>,
    EcKeyVerifier<'k, C, SHA256, SIG_LEN>,
    EcKeyVerifier<'k, C, SHA384, SIG_LEN>,
    EcKeyVerifier<'k, C, SHA512, SIG_LEN>,
>;

#[cfg(feature = "ecdsa")]
impl<C: NamedCurve + ECDSACurve> EcKeys<C> {
    fn from_spki<const PK_LEN: usize>(spki: &SubjectPublicKeyInfo<'_>) -> Result<Self, PKIXError>
    where
        C: Curve<PkUncompressed = [u8; PK_LEN]>,
    {
        let sha256: ECDSAPublicKey<C, SHA256> = spki.public_key()?;
        Ok(EcKeys {
            sha224: sha256.with_hash(),
            sha256,
            sha384: sha256.with_hash(),
            sha512: sha256.with_hash(),
        })
    }

    fn verifier<const SIG_LEN: usize>(
        &self,
        algorithm: &AlgorithmIdentifier<'_>,
    ) -> Result<EcVerifier<'_, C, SIG_LEN>, PKIXError>
    where
        C: Curve<Signature = [u8; SIG_LEN]>,
    {
        if let Some(verifier) = serve(&self.sha224, algorithm)? {
            return Ok(Either::Left(Either::Left(verifier)));
        }
        if let Some(verifier) = serve(&self.sha256, algorithm)? {
            return Ok(Either::Left(Either::Right(verifier)));
        }
        if let Some(verifier) = serve(&self.sha384, algorithm)? {
            return Ok(Either::Right(Either::Left(verifier)));
        }
        if let Some(verifier) = serve(&self.sha512, algorithm)? {
            return Ok(Either::Right(Either::Right(verifier)));
        }
        Err(PKIXError::AlgorithmMismatch)
    }
}

#[cfg(feature = "rsa")]
type Pkcs1<K, H> = RSASSA_PKCS1_v1_5<K, H>;
#[cfg(feature = "rsa")]
type Pss<K, H> = RSASSA_PSS<K, H, Conventional>;

#[cfg(feature = "rsa")]
/// An RSA key of size `K` under each scheme served, a verifier borrowing its key as the
/// key of one: RSASSA-PKCS1-v1_5 and RSASSA-PSS with MGF1 over the message hash and a salt
/// of its length, each over SHA-224, SHA-256, SHA-384 and SHA-512, and RSASSA-PKCS1-v1_5
/// over SHA-1, which the policy has to allow. A slot is empty when the key's identifier
/// does not allow the scheme (an `id-RSASSA-PSS` key, and its parameters).
struct RsaKeys<K: RSASize>
where
    Pkcs1<K, SHA1>: RSASignatureAlgorithm<Size = K>,
    Pkcs1<K, SHA224>: RSASignatureAlgorithm<Size = K>,
    Pkcs1<K, SHA256>: RSASignatureAlgorithm<Size = K>,
    Pkcs1<K, SHA384>: RSASignatureAlgorithm<Size = K>,
    Pkcs1<K, SHA512>: RSASignatureAlgorithm<Size = K>,
    Pss<K, SHA224>: RSASignatureAlgorithm<Size = K>,
    Pss<K, SHA256>: RSASignatureAlgorithm<Size = K>,
    Pss<K, SHA384>: RSASignatureAlgorithm<Size = K>,
    Pss<K, SHA512>: RSASignatureAlgorithm<Size = K>,
{
    pkcs1_sha1: Option<RSAPublicKey<Pkcs1<K, SHA1>>>,
    pkcs1_sha224: Option<RSAPublicKey<Pkcs1<K, SHA224>>>,
    pkcs1_sha256: Option<RSAPublicKey<Pkcs1<K, SHA256>>>,
    pkcs1_sha384: Option<RSAPublicKey<Pkcs1<K, SHA384>>>,
    pkcs1_sha512: Option<RSAPublicKey<Pkcs1<K, SHA512>>>,
    pss_sha224: Option<RSAPublicKey<Pss<K, SHA224>>>,
    pss_sha256: Option<RSAPublicKey<Pss<K, SHA256>>>,
    pss_sha384: Option<RSAPublicKey<Pss<K, SHA384>>>,
    pss_sha512: Option<RSAPublicKey<Pss<K, SHA512>>>,
}

#[cfg(feature = "rsa")]
type RsaKeyVerifier<'k, A, const SIG_LEN: usize> =
    KeyOnePassVerifier<'k, A, RSAPublicKey<A>, SIG_LEN>;
#[cfg(feature = "rsa")]
/// The verifier of `sha-1WithRSAEncryption` (RFC 3279 Section 2.2.1), which exists only
/// here, behind [`VerifierPolicy::allow_sha1_with_rsa`]: the algorithm has no
/// [`PKIXSignatureAlgorithm`](crate::operator::PKIXSignatureAlgorithm), so no typed
/// provider serves it and nothing signs with it.
struct Sha1Verifier<'k, K: RSASize, const SIG_LEN: usize>
where
    Pkcs1<K, SHA1>: RSASignatureAlgorithm<Size = K>,
    RSAPublicKey<Pkcs1<K, SHA1>>: VerifyingKey<Pkcs1<K, SHA1>, SIG_LEN>,
{
    verifier: <RSAPublicKey<Pkcs1<K, SHA1>> as VerifyingKey<Pkcs1<K, SHA1>, SIG_LEN>>::Verifier<'k>,
}

#[cfg(feature = "rsa")]
impl<K: RSASize, const SIG_LEN: usize> OnePassVerifier for Sha1Verifier<'_, K, SIG_LEN>
where
    Pkcs1<K, SHA1>: RSASignatureAlgorithm<Size = K>,
    RSAPublicKey<Pkcs1<K, SHA1>>: VerifyingKey<Pkcs1<K, SHA1>, SIG_LEN>,
{
    fn do_update(&mut self, data: &[u8]) {
        self.verifier.do_update(data);
    }

    /// The value is the signature as RFC 8017 Section 8.2.1 gives it, the length of the
    /// modulus.
    fn do_verify_final(self, value: &[u8]) -> Result<(), PKIXError> {
        let signature: &[u8; SIG_LEN] = value.try_into().map_err(|_| {
            PKIXError::Signature(SignatureError::DecodingError(
                "the signature value is not the algorithm's length",
            ))
        })?;
        self.verifier.do_verify_final(signature)?;
        Ok(())
    }
}

#[cfg(feature = "rsa")]
type RsaVerifier<'k, K, const SIG_LEN: usize> =
    Either<Sha1Verifier<'k, K, SIG_LEN>, RsaSha2Verifier<'k, K, SIG_LEN>>;
#[cfg(feature = "rsa")]
type RsaSha2Verifier<'k, K, const SIG_LEN: usize> = Either<
    Four<
        RsaKeyVerifier<'k, Pkcs1<K, SHA224>, SIG_LEN>,
        RsaKeyVerifier<'k, Pkcs1<K, SHA256>, SIG_LEN>,
        RsaKeyVerifier<'k, Pkcs1<K, SHA384>, SIG_LEN>,
        RsaKeyVerifier<'k, Pkcs1<K, SHA512>, SIG_LEN>,
    >,
    Four<
        RsaKeyVerifier<'k, Pss<K, SHA224>, SIG_LEN>,
        RsaKeyVerifier<'k, Pss<K, SHA256>, SIG_LEN>,
        RsaKeyVerifier<'k, Pss<K, SHA384>, SIG_LEN>,
        RsaKeyVerifier<'k, Pss<K, SHA512>, SIG_LEN>,
    >,
>;

#[cfg(feature = "rsa")]
impl<K: RSASize> RsaKeys<K>
where
    Pkcs1<K, SHA1>: RSASignatureAlgorithm<Size = K>,
    Pkcs1<K, SHA224>: RSASignatureAlgorithm<Size = K>,
    Pkcs1<K, SHA256>: RSASignatureAlgorithm<Size = K>,
    Pkcs1<K, SHA384>: RSASignatureAlgorithm<Size = K>,
    Pkcs1<K, SHA512>: RSASignatureAlgorithm<Size = K>,
    Pss<K, SHA224>: RSASignatureAlgorithm<Size = K>,
    Pss<K, SHA256>: RSASignatureAlgorithm<Size = K>,
    Pss<K, SHA384>: RSASignatureAlgorithm<Size = K>,
    Pss<K, SHA512>: RSASignatureAlgorithm<Size = K>,
{
    /// The key under every scheme its identifier allows, or the reason it is not a key of
    /// size `K`: a PSS key reads from either identifier, so its refusals are the key's.
    fn from_spki(spki: &SubjectPublicKeyInfo<'_>) -> Result<Self, PKIXError> {
        let keys = RsaKeys {
            pkcs1_sha1: rsa_public_components_from_spki::<K>(spki)
                .ok()
                .map(|components| components.into_key()),
            pkcs1_sha224: spki.public_key().ok(),
            pkcs1_sha256: spki.public_key().ok(),
            pkcs1_sha384: spki.public_key().ok(),
            pkcs1_sha512: spki.public_key().ok(),
            pss_sha224: spki.public_key().ok(),
            pss_sha256: spki.public_key().ok(),
            pss_sha384: spki.public_key().ok(),
            pss_sha512: spki.public_key().ok(),
        };
        let any = keys.pkcs1_sha256.is_some()
            || keys.pss_sha224.is_some()
            || keys.pss_sha256.is_some()
            || keys.pss_sha384.is_some()
            || keys.pss_sha512.is_some();
        if any {
            return Ok(keys);
        }
        Err(spki
            .public_key::<RSAPublicKey<Pss<K, SHA256>>>()
            .err()
            .unwrap_or(PKIXError::AlgorithmMismatch))
    }

    /// The verifier for `algorithm`; over SHA-1 only with `sha1` set, and otherwise
    /// [`PKIXError::NotAcceptedByPolicy`].
    fn verifier<const SIG_LEN: usize>(
        &self,
        algorithm: &AlgorithmIdentifier<'_>,
        sha1: bool,
    ) -> Result<RsaVerifier<'_, K, SIG_LEN>, PKIXError>
    where
        K: RSASize<Modulus = [u8; SIG_LEN]>,
        RSAPublicKey<Pkcs1<K, SHA1>>: VerifyingKey<Pkcs1<K, SHA1>, SIG_LEN>,
    {
        // RFC 3279 Section 2.2.1 has the parameters NULL; they are accepted absent as the
        // SHA-2 identifiers' are.
        let named = algorithm.algorithm == oid::SHA1_WITH_RSA_ENCRYPTION
            && matches!(
                algorithm.parameters,
                None | Some(crate::x509::AlgorithmParameters::Null(_))
            );
        match &self.pkcs1_sha1 {
            Some(_) if named && !sha1 => Err(PKIXError::NotAcceptedByPolicy),
            Some(key) if named => {
                Ok(Either::Left(Sha1Verifier { verifier: key.create_verifier(())? }))
            }
            _ => self.sha2_verifier(algorithm).map(Either::Right),
        }
    }

    fn sha2_verifier<const SIG_LEN: usize>(
        &self,
        algorithm: &AlgorithmIdentifier<'_>,
    ) -> Result<RsaSha2Verifier<'_, K, SIG_LEN>, PKIXError>
    where
        K: RSASize<Modulus = [u8; SIG_LEN]>,
    {
        if let Some(verifier) = serve_slot(&self.pkcs1_sha224, algorithm)? {
            return Ok(Either::Left(Either::Left(Either::Left(verifier))));
        }
        if let Some(verifier) = serve_slot(&self.pkcs1_sha256, algorithm)? {
            return Ok(Either::Left(Either::Left(Either::Right(verifier))));
        }
        if let Some(verifier) = serve_slot(&self.pkcs1_sha384, algorithm)? {
            return Ok(Either::Left(Either::Right(Either::Left(verifier))));
        }
        if let Some(verifier) = serve_slot(&self.pkcs1_sha512, algorithm)? {
            return Ok(Either::Left(Either::Right(Either::Right(verifier))));
        }
        if let Some(verifier) = serve_slot(&self.pss_sha224, algorithm)? {
            return Ok(Either::Right(Either::Left(Either::Left(verifier))));
        }
        if let Some(verifier) = serve_slot(&self.pss_sha256, algorithm)? {
            return Ok(Either::Right(Either::Left(Either::Right(verifier))));
        }
        if let Some(verifier) = serve_slot(&self.pss_sha384, algorithm)? {
            return Ok(Either::Right(Either::Right(Either::Left(verifier))));
        }
        if let Some(verifier) = serve_slot(&self.pss_sha512, algorithm)? {
            return Ok(Either::Right(Either::Right(Either::Right(verifier))));
        }
        Err(PKIXError::AlgorithmMismatch)
    }
}

#[cfg(feature = "rsa")]
/// [`serve`] over a slot, an empty one serving nothing.
fn serve_slot<'k, A, K, const SIG_LEN: usize>(
    slot: &'k Option<K>,
    algorithm: &AlgorithmIdentifier<'_>,
) -> Result<Option<KeyOnePassVerifier<'k, A, K, SIG_LEN>>, PKIXError>
where
    A: crate::operator::PKIXSignatureAlgorithm<SIG_LEN>,
    K: bouncycastle_core::signature_key::VerifyingKey<A, SIG_LEN> + 'k,
{
    match slot {
        Some(key) => serve(key, algorithm),
        None => Ok(None),
    }
}

// One key, held once: boxing the larger variants would need an allocator.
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
    #[cfg(feature = "sm2")]
    SM2(SM2PublicKey),
    #[cfg(feature = "eddsa")]
    Ed25519(Ed25519PublicKey),
    #[cfg(feature = "eddsa")]
    Ed448(Ed448PublicKey),
    #[cfg(feature = "mldsa")]
    MlDsa44(MLDSA44PublicKey),
    #[cfg(feature = "mldsa")]
    MlDsa65(MLDSA65PublicKey),
    #[cfg(feature = "mldsa")]
    MlDsa87(MLDSA87PublicKey),
    #[cfg(feature = "rsa")]
    Rsa2048(RsaKeys<RSA2048>),
    #[cfg(feature = "rsa")]
    Rsa3072(RsaKeys<RSA3072>),
    #[cfg(feature = "rsa")]
    Rsa4096(RsaKeys<RSA4096>),
    #[cfg(feature = "slhdsa")]
    SlhDsa(AnySLHDSAPublicKey),
    #[cfg(feature = "lms")]
    Hss(HSSPublicKey),
}

#[allow(clippy::large_enum_variant)]
enum Verifier<'k> {
    #[cfg(feature = "ecdsa")]
    P256(EcVerifier<'k, P256, 64>),
    #[cfg(feature = "ecdsa")]
    P384(EcVerifier<'k, P384, 96>),
    #[cfg(feature = "ecdsa")]
    P521(EcVerifier<'k, P521, 132>),
    #[cfg(feature = "ecdsa")]
    Secp256K1(EcVerifier<'k, Secp256K1, 64>),
    #[cfg(feature = "ecdsa")]
    Bp256r1(EcVerifier<'k, Bp256r1, 64>),
    #[cfg(feature = "ecdsa")]
    Bp384r1(EcVerifier<'k, Bp384r1, 96>),
    #[cfg(feature = "ecdsa")]
    Bp512r1(EcVerifier<'k, Bp512r1, 128>),
    #[cfg(feature = "sm2")]
    SM2(KeyOnePassVerifier<'k, SM2, SM2PublicKey, SM2_SIG_LEN>),
    #[cfg(feature = "mldsa")]
    MlDsa44(KeyOnePassVerifier<'k, MLDSA44, MLDSA44PublicKey, MLDSA44_SIG_LEN>),
    #[cfg(feature = "mldsa")]
    MlDsa65(KeyOnePassVerifier<'k, MLDSA65, MLDSA65PublicKey, MLDSA65_SIG_LEN>),
    #[cfg(feature = "mldsa")]
    MlDsa87(KeyOnePassVerifier<'k, MLDSA87, MLDSA87PublicKey, MLDSA87_SIG_LEN>),
    #[cfg(feature = "rsa")]
    Rsa2048(RsaVerifier<'k, RSA2048, 256>),
    #[cfg(feature = "rsa")]
    Rsa3072(RsaVerifier<'k, RSA3072, 384>),
    #[cfg(feature = "rsa")]
    Rsa4096(RsaVerifier<'k, RSA4096, 512>),
    // No key served has a verifier that takes its value at the end.
    #[cfg(not(any(feature = "ecdsa", feature = "mldsa", feature = "rsa")))]
    Never(core::convert::Infallible, core::marker::PhantomData<&'k ()>),
}

/// The [`ContentVerifier`] an [`AnyKeyVerifierProvider`] hands out.
pub struct AnyKeyVerifier<'k>(WithValue<'k>);

/// A verifier that has its value: one that would take it at the end, with the value kept
/// for it, or one made from it.
#[allow(clippy::large_enum_variant)]
enum WithValue<'k> {
    Kept(Verifier<'k>, &'k [u8]),
    #[cfg(feature = "eddsa")]
    Ed25519(OneShotKeyVerifier<'k, Ed25519PublicKey>),
    #[cfg(feature = "eddsa")]
    Ed448(OneShotKeyVerifier<'k, Ed448PublicKey>),
    #[cfg(feature = "slhdsa")]
    SlhDsa(AnySLHDSAVerifier<'k>),
    #[cfg(feature = "lms")]
    Hss(HSSKeyVerifier<'k>),
}

impl ContentVerifier for AnyKeyVerifier<'_> {
    fn do_update(&mut self, data: &[u8]) {
        match &mut self.0 {
            WithValue::Kept(verifier, _) => AnyKeyOnePassVerifier::update(verifier, data),
            #[cfg(feature = "eddsa")]
            WithValue::Ed25519(verifier) => verifier.do_update(data),
            #[cfg(feature = "eddsa")]
            WithValue::Ed448(verifier) => verifier.do_update(data),
            #[cfg(feature = "slhdsa")]
            WithValue::SlhDsa(verifier) => verifier.do_update(data),
            #[cfg(feature = "lms")]
            WithValue::Hss(verifier) => verifier.do_update(data),
        }
    }

    fn do_verify_final(self) -> Result<(), PKIXError> {
        match self.0 {
            WithValue::Kept(verifier, value) => {
                AnyKeyOnePassVerifier(verifier).do_verify_final(value)
            }
            #[cfg(feature = "eddsa")]
            WithValue::Ed25519(verifier) => verifier.do_verify_final(),
            #[cfg(feature = "eddsa")]
            WithValue::Ed448(verifier) => verifier.do_verify_final(),
            #[cfg(feature = "slhdsa")]
            WithValue::SlhDsa(verifier) => verifier.do_verify_final(),
            #[cfg(feature = "lms")]
            WithValue::Hss(verifier) => verifier.do_verify_final(),
        }
    }
}

/// The [`OnePassVerifier`] an [`AnyKeyVerifierProvider`] hands out.
pub struct AnyKeyOnePassVerifier<'k>(Verifier<'k>);

impl AnyKeyOnePassVerifier<'_> {
    fn update(verifier: &mut Verifier<'_>, data: &[u8]) {
        match verifier {
            #[cfg(feature = "ecdsa")]
            Verifier::P256(verifier) => verifier.do_update(data),
            #[cfg(feature = "ecdsa")]
            Verifier::P384(verifier) => verifier.do_update(data),
            #[cfg(feature = "ecdsa")]
            Verifier::P521(verifier) => verifier.do_update(data),
            #[cfg(feature = "ecdsa")]
            Verifier::Secp256K1(verifier) => verifier.do_update(data),
            #[cfg(feature = "ecdsa")]
            Verifier::Bp256r1(verifier) => verifier.do_update(data),
            #[cfg(feature = "ecdsa")]
            Verifier::Bp384r1(verifier) => verifier.do_update(data),
            #[cfg(feature = "ecdsa")]
            Verifier::Bp512r1(verifier) => verifier.do_update(data),
            #[cfg(feature = "sm2")]
            Verifier::SM2(verifier) => verifier.do_update(data),
            #[cfg(feature = "mldsa")]
            Verifier::MlDsa44(verifier) => verifier.do_update(data),
            #[cfg(feature = "mldsa")]
            Verifier::MlDsa65(verifier) => verifier.do_update(data),
            #[cfg(feature = "mldsa")]
            Verifier::MlDsa87(verifier) => verifier.do_update(data),
            #[cfg(feature = "rsa")]
            Verifier::Rsa2048(verifier) => verifier.do_update(data),
            #[cfg(feature = "rsa")]
            Verifier::Rsa3072(verifier) => verifier.do_update(data),
            #[cfg(feature = "rsa")]
            Verifier::Rsa4096(verifier) => verifier.do_update(data),
            #[cfg(not(any(feature = "ecdsa", feature = "mldsa", feature = "rsa")))]
            Verifier::Never(never, _) => match *never {},
        }
    }
}

/// `verifier`'s final call. Never inlined: an ML-DSA-87 key's has its expanded matrix, 57 kB, in
/// its frame, which a final that held each key's own would take for every key.
#[inline(never)]
fn finish<V: OnePassVerifier>(verifier: V, value: &[u8]) -> Result<(), PKIXError> {
    verifier.do_verify_final(value)
}

impl OnePassVerifier for AnyKeyOnePassVerifier<'_> {
    fn do_update(&mut self, data: &[u8]) {
        Self::update(&mut self.0, data);
    }

    fn do_verify_final(self, value: &[u8]) -> Result<(), PKIXError> {
        match self.0 {
            #[cfg(feature = "ecdsa")]
            Verifier::P256(verifier) => finish(verifier, value),
            #[cfg(feature = "ecdsa")]
            Verifier::P384(verifier) => finish(verifier, value),
            #[cfg(feature = "ecdsa")]
            Verifier::P521(verifier) => finish(verifier, value),
            #[cfg(feature = "ecdsa")]
            Verifier::Secp256K1(verifier) => finish(verifier, value),
            #[cfg(feature = "ecdsa")]
            Verifier::Bp256r1(verifier) => finish(verifier, value),
            #[cfg(feature = "ecdsa")]
            Verifier::Bp384r1(verifier) => finish(verifier, value),
            #[cfg(feature = "ecdsa")]
            Verifier::Bp512r1(verifier) => finish(verifier, value),
            #[cfg(feature = "sm2")]
            Verifier::SM2(verifier) => finish(verifier, value),
            #[cfg(feature = "mldsa")]
            Verifier::MlDsa44(verifier) => finish(verifier, value),
            #[cfg(feature = "mldsa")]
            Verifier::MlDsa65(verifier) => finish(verifier, value),
            #[cfg(feature = "mldsa")]
            Verifier::MlDsa87(verifier) => finish(verifier, value),
            #[cfg(feature = "rsa")]
            Verifier::Rsa2048(verifier) => finish(verifier, value),
            #[cfg(feature = "rsa")]
            Verifier::Rsa3072(verifier) => finish(verifier, value),
            #[cfg(feature = "rsa")]
            Verifier::Rsa4096(verifier) => finish(verifier, value),
            #[cfg(not(any(feature = "ecdsa", feature = "mldsa", feature = "rsa")))]
            Verifier::Never(never, _) => match never {},
        }
    }
}

/// A [`ContentVerifierProvider`] over the key of a `SubjectPublicKeyInfo`, its type read
/// from the algorithm identifier when the provider is made, for a verifier that does not
/// know the signer's algorithm in advance. A caller that does names the key type and uses
/// [`KeyVerifierProvider`](crate::operator::KeyVerifierProvider), which links only that algorithm.
///
/// A [`VerifierPolicy`] given through [`with_policy`](Self::with_policy) narrows what is
/// accepted. What is served follows the crate's `ecdsa`, `eddsa`, `lms`, `mldsa`, `rsa`, `slhdsa`
/// and `sm2` features: a family whose feature is off is not linked, and its keys are unsupported.
///
/// # Keys
/// - EC keys on the seven named curves, verifying `ecdsa-with-SHA224`, `-SHA256`, `-SHA384`
///   and `-SHA512`.
/// - EC keys on the SM2 curve, verifying SM2 with SM3 and nothing else, under
///   `operator::sm2::DEFAULT_SIGNER_ID` as the signer's identifier or the one
///   `VerifierPolicy::sm2_signer_id` gives.
/// - Ed25519 and Ed448 keys, which it serves as a [`ContentVerifierProvider`] only: their
///   verifier is made from the signature.
/// - ML-DSA-44, -65 and -87 keys.
/// - RSA keys of 2048, 3072 and 4096 bits, verifying `sha*WithRSAEncryption` and RSASSA-PSS
///   with MGF1 over the message hash and a salt of the hash's length, over the same four
///   hashes; an `id-RSASSA-PSS` key verifies only what its parameters allow.
///   With [`VerifierPolicy::allow_sha1_with_rsa`], `sha-1WithRSAEncryption` as well.
/// - SLH-DSA keys of the twelve parameter sets, in the pure form, which it serves as a
///   [`ContentVerifierProvider`] only: their verifier is made from the signature.
/// - HSS keys, of any of SP 800-208's parameter sets and up to eight levels, LMS's being those
///   of one level, as a [`ContentVerifierProvider`] only, for the same reason. A caller that
///   accepts only some of them reads the key with [`SubjectPublicKeyInfo::public_key`] as an
///   `HSSPublicKey`, which says what it is, before it makes the provider.
///
/// # Content digests
/// A CMS signer may name SHA-224, SHA-256, SHA-384 or SHA-512 with an EC or RSA key, and
/// SHA-1 where its signature is `sha-1WithRSAEncryption` under a policy that allows it. With
/// an ML-DSA key it may name the SHA-2 digests of RFC 9882 Section 3.3's Table 1: SHA-256,
/// SHA-384 and SHA-512 for ML-DSA-44, the last two for ML-DSA-65, SHA-512 for ML-DSA-87
/// ("Verifiers MAY reject a signature if the signer's choice of digest algorithm does not
/// meet the security requirements of their choice of ML-DSA parameter set"). With an Ed25519
/// key it may name SHA-512, and with an Ed448 key SHAKE256 at 512 bits, as
/// `shake256_512_as` (feature `eddsa`) reads it (RFC 8419 Section
/// 2.3). With an SLH-DSA key it may name SHA-256, SHA-384, SHA-512, SHAKE128 (a 256-bit
/// output) or SHAKE256 (a 512-bit output), whichever of them is "at least twice the size of
/// the hash function used in the SLH-DSA tree" (RFC 9814 Section 4): any for the 128-bit
/// sets, SHA-384, SHA-512 and SHAKE256 for the 192-bit sets, SHA-512 and SHAKE256 for the
/// 256-bit sets. With an HSS key it names the hash function of the tree, SHA-256 or SHAKE256 (a
/// 512-bit output), and no other (RFC 9708 Section 5), except to
/// [`SignerInfo::verify`](crate::cms::SignerInfo::verify) and
/// [`verify_digest`](crate::cms::SignerInfo::verify_digest), where the caller names the digest.
/// With an SM2 key it may name SM3.
///
/// ```
/// use bouncycastle_core::traits::KeyPairGenerator;
/// use bouncycastle_pkix::operator::{AnyKeyVerifierProvider, KeySigner};
/// use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
/// use bouncycastle_pkix::x509::{
///     Certificate, CertificateBuilder, NameBuilder, Time, Validity,
/// };
/// use bouncycastle_pkix::asn1::Int;
/// use bouncycastle_pqc::mldsa::{MLDSA44_PK_LEN, MLDSA44PrivateKey};
/// use bouncycastle_rng::DefaultRNG;
///
/// let mut rng = DefaultRNG::default();
/// let (pk, sk) = MLDSA44PrivateKey::generate(&mut rng)?;
/// let mut spki_scratch = [0u8; MLDSA44_PK_LEN];
/// let mut scratch = [0u8; 64];
/// let name = NameBuilder::new(&mut scratch).with_common_name("Example CA").finish()?;
/// let der = CertificateBuilder::self_signed(
///     Int::new(&[0x01])?,
///     name,
///     Validity::new(Time::new(2026, 1, 1, 0, 0, 0)?, Time::new(2036, 1, 1, 0, 0, 0)?),
///     pk.to_spki(&mut spki_scratch)?,
/// )
/// .sign(KeySigner::new(&sk, &mut rng)?)?;
///
/// // The verifier is told nothing about the algorithm.
/// let certificate = Certificate::from_der(&der)?;
/// let provider = AnyKeyVerifierProvider::from_certificate(&certificate)?;
/// certificate.verify_signature(&provider)?;
/// # Ok::<(), bouncycastle_pkix::PKIXError>(())
/// ```
pub struct AnyKeyVerifierProvider<'a> {
    keys: Keys,
    policy: VerifierPolicy<'a>,
}

impl AnyKeyVerifierProvider<'static> {
    /// A provider over the key in `spki`. An RSA key is used as its decoding makes it: nothing
    /// here completes the validation of SP 800-89 Section 5.3.3, of which the key's constructor
    /// made the tests that need no RNG. A caller that needs the rest of a key it received reads
    /// the key with [`SubjectPublicKeyInfo::public_key`] and calls `RSAPublicKey::validate` on it
    /// first.
    ///
    /// # Errors
    /// [`PKIXError::UnsupportedKeyAlgorithm`] if the algorithm or the curve is not one of
    /// those above, [`PKIXError::AlgorithmMismatch`] if its parameters are not the
    /// algorithm's, and the key type's decoding error if the octets are not a valid key,
    /// which for RSA includes a key of another size.
    pub fn from_spki(spki: &SubjectPublicKeyInfo<'_>) -> Result<Self, PKIXError> {
        let algorithm = &spki.algorithm.algorithm;
        #[cfg(feature = "ecdsa")]
        if *algorithm == oid::ID_EC_PUBLIC_KEY {
            let Some(AlgorithmParameters::OID(curve)) = &spki.algorithm.parameters else {
                return Err(PKIXError::AlgorithmMismatch);
            };
            return Self::build(|| Self::ec_keys(curve, spki));
        }
        #[cfg(feature = "eddsa")]
        {
            if *algorithm == oid::ID_ED25519 {
                return Self::build(|| Ok(Keys::Ed25519(spki.public_key()?)));
            }
            if *algorithm == oid::ID_ED448 {
                return Self::build(|| Ok(Keys::Ed448(spki.public_key()?)));
            }
        }
        #[cfg(feature = "mldsa")]
        {
            if *algorithm == oid::ID_ML_DSA_44 {
                return Self::build(|| Ok(Keys::MlDsa44(spki.public_key()?)));
            }
            if *algorithm == oid::ID_ML_DSA_65 {
                return Self::build(|| Ok(Keys::MlDsa65(spki.public_key()?)));
            }
            if *algorithm == oid::ID_ML_DSA_87 {
                return Self::build(|| Ok(Keys::MlDsa87(spki.public_key()?)));
            }
        }
        #[cfg(feature = "slhdsa")]
        if let Some(key) = AnySLHDSAPublicKey::from_spki(spki) {
            return Self::build(|| Ok(Keys::SlhDsa(key?)));
        }
        #[cfg(feature = "lms")]
        if *algorithm == oid::ID_ALG_HSS_LMS_HASHSIG {
            return Self::build(|| Ok(Keys::Hss(spki.public_key()?)));
        }
        #[cfg(feature = "rsa")]
        if *algorithm == oid::RSA_ENCRYPTION || *algorithm == oid::ID_RSASSA_PSS {
            // The size is the modulus's, which only decoding tells: the first that fits.
            return Self::build(|| {
                Ok(if let Ok(keys) = RsaKeys::<RSA2048>::from_spki(spki) {
                    Keys::Rsa2048(keys)
                } else if let Ok(keys) = RsaKeys::<RSA3072>::from_spki(spki) {
                    Keys::Rsa3072(keys)
                } else {
                    Keys::Rsa4096(RsaKeys::<RSA4096>::from_spki(spki)?)
                })
            });
        }
        Err(PKIXError::UnsupportedKeyAlgorithm)
    }

    /// The provider over the keys `read` gives. Never inlined, and instantiated for each
    /// kind of key: [`from_spki`](Self::from_spki) with every read inlined into it has a
    /// frame holding a key of each kind, several times the largest, whichever is read.
    #[inline(never)]
    fn build(read: impl FnOnce() -> Result<Keys, PKIXError>) -> Result<Self, PKIXError> {
        Ok(Self::of(read()?))
    }

    const fn of(keys: Keys) -> Self {
        AnyKeyVerifierProvider { keys, policy: VerifierPolicy::new() }
    }

    /// This provider under `policy`.
    ///
    /// # Errors
    /// [`PKIXError::NotAcceptedByPolicy`] if the key is an EC key on a curve the policy
    /// does not list or an RSA key shorter than its minimum. A signature algorithm it does
    /// not list is refused when a verifier is asked for.
    pub fn with_policy<'p>(
        self,
        policy: VerifierPolicy<'p>,
    ) -> Result<AnyKeyVerifierProvider<'p>, PKIXError> {
        // The policy is set in the provider as it was passed, so that the only copy made
        // of it here is the one returned.
        let mut provider: AnyKeyVerifierProvider<'p> = self;
        provider.set_policy(policy)?;
        Ok(provider)
    }

    /// A provider over `certificate`'s subject key. Nothing about the certificate is
    /// checked: whether to trust the key is the caller's decision.
    ///
    /// # Errors
    /// As [`from_spki`](Self::from_spki).
    pub fn from_certificate(certificate: &Certificate<'_>) -> Result<Self, PKIXError> {
        Self::from_spki(&certificate.tbs().subject_public_key_info)
    }

    #[cfg(feature = "ecdsa")]
    fn ec_keys(curve: &OID<'_>, spki: &SubjectPublicKeyInfo<'_>) -> Result<Keys, PKIXError> {
        #[cfg(feature = "sm2")]
        if *curve == oid::SM2P256V1 {
            return Ok(Keys::SM2(spki.public_key()?));
        }
        Ok(if *curve == P256::OID {
            Keys::P256(EcKeys::from_spki(spki)?)
        } else if *curve == P384::OID {
            Keys::P384(EcKeys::from_spki(spki)?)
        } else if *curve == P521::OID {
            Keys::P521(EcKeys::from_spki(spki)?)
        } else if *curve == Secp256K1::OID {
            Keys::Secp256K1(EcKeys::from_spki(spki)?)
        } else if *curve == Bp256r1::OID {
            Keys::Bp256r1(EcKeys::from_spki(spki)?)
        } else if *curve == Bp384r1::OID {
            Keys::Bp384r1(EcKeys::from_spki(spki)?)
        } else if *curve == Bp512r1::OID {
            Keys::Bp512r1(EcKeys::from_spki(spki)?)
        } else {
            return Err(PKIXError::UnsupportedKeyAlgorithm);
        })
    }
}

impl<'p> AnyKeyVerifierProvider<'p> {
    /// Puts this provider under `policy` where it lies, as
    /// [`with_policy`](AnyKeyVerifierProvider::with_policy) does of one it is given and
    /// returns by value.
    ///
    /// # Errors
    /// As `with_policy`; the provider keeps the policy it had.
    pub(crate) fn set_policy(&mut self, policy: VerifierPolicy<'p>) -> Result<(), PKIXError> {
        let curve_ok = match (self.curve(), policy.curves) {
            (Some(curve), Some(accepted)) => accepted.contains(&curve),
            _ => true,
        };
        let size_ok = self.rsa_bits().is_none_or(|bits| bits >= policy.min_rsa_bits);
        if !curve_ok || !size_ok {
            return Err(PKIXError::NotAcceptedByPolicy);
        }
        self.policy = policy;
        Ok(())
    }
}

impl AnyKeyVerifierProvider<'_> {
    /// The named curve of an EC key.
    fn curve(&self) -> Option<OID<'static>> {
        match self.keys {
            #[cfg(feature = "ecdsa")]
            Keys::P256(_) => Some(P256::OID),
            #[cfg(feature = "ecdsa")]
            Keys::P384(_) => Some(P384::OID),
            #[cfg(feature = "ecdsa")]
            Keys::P521(_) => Some(P521::OID),
            #[cfg(feature = "ecdsa")]
            Keys::Secp256K1(_) => Some(Secp256K1::OID),
            #[cfg(feature = "ecdsa")]
            Keys::Bp256r1(_) => Some(Bp256r1::OID),
            #[cfg(feature = "ecdsa")]
            Keys::Bp384r1(_) => Some(Bp384r1::OID),
            #[cfg(feature = "ecdsa")]
            Keys::Bp512r1(_) => Some(Bp512r1::OID),
            #[cfg(feature = "sm2")]
            Keys::SM2(_) => Some(oid::SM2P256V1),
            #[allow(unreachable_patterns)]
            _ => None,
        }
    }

    /// The modulus length of an RSA key, in bits.
    fn rsa_bits(&self) -> Option<usize> {
        match self.keys {
            #[cfg(feature = "rsa")]
            Keys::Rsa2048(_) => Some(2048),
            #[cfg(feature = "rsa")]
            Keys::Rsa3072(_) => Some(3072),
            #[cfg(feature = "rsa")]
            Keys::Rsa4096(_) => Some(4096),
            #[allow(unreachable_patterns)]
            _ => None,
        }
    }

    /// The content digests a signer may name with this key.
    fn content_digests(&self) -> &'static [OID<'static>] {
        static SHA1_AND_SHA2: [OID<'static>; 5] =
            [ID_SHA1, ID_SHA224, ID_SHA256, ID_SHA384, ID_SHA512];
        let (_, sha2) = SHA1_AND_SHA2.split_at(1);
        #[cfg(feature = "sm2")]
        if matches!(self.keys, Keys::SM2(_)) {
            return &[crate::operator::oid::ID_SM3];
        }
        if self.rsa_bits().is_some() && self.policy.sha1_with_rsa {
            return &SHA1_AND_SHA2;
        }
        if self.curve().is_some() || self.rsa_bits().is_some() {
            return sha2;
        }
        // RFC 9882 Section 3.3's Table 1, less the SHA-3 digests, and RFC 8419 Section 2.3.
        match self.keys {
            #[cfg(feature = "eddsa")]
            Keys::Ed25519(_) => sha2.get(3..).unwrap_or(sha2),
            #[cfg(feature = "eddsa")]
            Keys::Ed448(_) => {
                &[crate::operator::oid::ID_SHAKE256_LEN, crate::operator::oid::ID_SHAKE256]
            }
            #[cfg(feature = "mldsa")]
            Keys::MlDsa44(_) => sha2.get(1..).unwrap_or(sha2),
            #[cfg(feature = "mldsa")]
            Keys::MlDsa65(_) => sha2.get(2..).unwrap_or(sha2),
            #[cfg(feature = "mldsa")]
            Keys::MlDsa87(_) => sha2.get(3..).unwrap_or(sha2),
            #[allow(unreachable_patterns)]
            _ => sha2,
        }
    }
}

impl ContentVerifierProvider for AnyKeyVerifierProvider<'_> {
    type Verifier<'p>
        = AnyKeyVerifier<'p>
    where
        Self: 'p;

    fn accepts_signed_as_read(&self) -> bool {
        self.policy.signed_as_read
    }

    /// The key's verifier for `algorithm`, when the policy lists it and the key's type
    /// verifies it.
    fn verifier<'p>(
        &'p self,
        algorithm: &AlgorithmIdentifier<'_>,
        value: &'p [u8],
    ) -> Result<Self::Verifier<'p>, PKIXError> {
        self.check_policy(algorithm)?;
        Ok(AnyKeyVerifier(match &self.keys {
            #[cfg(feature = "eddsa")]
            Keys::Ed25519(key) => {
                WithValue::Ed25519(OneShotKeyVerifier::new(key, algorithm, value)?)
            }
            #[cfg(feature = "eddsa")]
            Keys::Ed448(key) => WithValue::Ed448(OneShotKeyVerifier::new(key, algorithm, value)?),
            #[cfg(feature = "slhdsa")]
            Keys::SlhDsa(key) => WithValue::SlhDsa(key.verifier(algorithm, value)?),
            #[cfg(feature = "lms")]
            Keys::Hss(key) => WithValue::Hss(HSSKeyVerifier::new(key, algorithm, value)?),
            #[allow(unreachable_patterns)]
            _ => WithValue::Kept(self.late_value_verifier(algorithm)?, value),
        }))
    }

    /// The digest the signer names, when it is one of the key's (the type's Content
    /// digests section).
    fn content_digest_out(
        &self,
        digest_algorithm: &AlgorithmIdentifier<'_>,
        content: &[u8],
        out: &mut [u8; MAX_DIGEST_LEN],
    ) -> Result<usize, PKIXError> {
        #[cfg(feature = "slhdsa")]
        if let Keys::SlhDsa(key) = &self.keys {
            return key.content_digest_out(digest_algorithm, content, out);
        }
        #[cfg(feature = "lms")]
        if let Keys::Hss(key) = &self.keys {
            return crate::operator::lms::content_digest_out(key, digest_algorithm, content, out);
        }
        let named = &digest_algorithm.algorithm;
        if !self.content_digests().contains(named) {
            return Err(PKIXError::AlgorithmMismatch);
        }
        #[cfg(feature = "rsa")]
        if *named == ID_SHA1 {
            return digest_as::<SHA1>(digest_algorithm, content, out);
        }
        #[cfg(feature = "eddsa")]
        if matches!(self.keys, Keys::Ed448(_)) {
            return crate::operator::eddsa::shake256_512_as(digest_algorithm, content, out);
        }
        #[cfg(feature = "sm2")]
        if matches!(self.keys, Keys::SM2(_)) {
            return digest_as::<bouncycastle_digest::sm3::SM3>(digest_algorithm, content, out);
        }
        if *named == ID_SHA224 {
            digest_as::<SHA224>(digest_algorithm, content, out)
        } else if *named == ID_SHA256 {
            digest_as::<SHA256>(digest_algorithm, content, out)
        } else if *named == ID_SHA384 {
            digest_as::<SHA384>(digest_algorithm, content, out)
        } else {
            digest_as::<SHA512>(digest_algorithm, content, out)
        }
    }
}

/// For every key but an Ed25519, an Ed448, an HSS or an SLH-DSA key, whose verifier needs the
/// signature before what is signed: for one of those, [`PKIXError::AlgorithmMismatch`].
impl OnePassVerifierProvider for AnyKeyVerifierProvider<'_> {
    type OnePassVerifier<'p>
        = AnyKeyOnePassVerifier<'p>
    where
        Self: 'p;

    fn one_pass_verifier<'p>(
        &'p self,
        algorithm: &AlgorithmIdentifier<'_>,
    ) -> Result<Self::OnePassVerifier<'p>, PKIXError> {
        self.check_policy(algorithm)?;
        Ok(AnyKeyOnePassVerifier(self.late_value_verifier(algorithm)?))
    }
}

impl AnyKeyVerifierProvider<'_> {
    fn check_policy(&self, algorithm: &AlgorithmIdentifier<'_>) -> Result<(), PKIXError> {
        if self.policy.signatures.is_some_and(|accepted| !accepted.contains(&algorithm.algorithm)) {
            return Err(PKIXError::NotAcceptedByPolicy);
        }
        Ok(())
    }

    /// The key's verifier for `algorithm` that takes the value at the end, when the key's
    /// type has one that verifies it.
    fn late_value_verifier(
        &self,
        algorithm: &AlgorithmIdentifier<'_>,
    ) -> Result<Verifier<'_>, PKIXError> {
        #[cfg(feature = "mldsa")]
        let missing = PKIXError::AlgorithmMismatch;
        #[cfg(feature = "rsa")]
        let sha1 = self.policy.sha1_with_rsa;
        Ok(match &self.keys {
            #[cfg(feature = "eddsa")]
            Keys::Ed25519(_) | Keys::Ed448(_) => return Err(PKIXError::AlgorithmMismatch),
            #[cfg(feature = "slhdsa")]
            Keys::SlhDsa(_) => return Err(PKIXError::AlgorithmMismatch),
            #[cfg(feature = "lms")]
            Keys::Hss(_) => return Err(PKIXError::AlgorithmMismatch),
            #[cfg(feature = "ecdsa")]
            Keys::P256(keys) => Verifier::P256(keys.verifier(algorithm)?),
            #[cfg(feature = "ecdsa")]
            Keys::P384(keys) => Verifier::P384(keys.verifier(algorithm)?),
            #[cfg(feature = "ecdsa")]
            Keys::P521(keys) => Verifier::P521(keys.verifier(algorithm)?),
            #[cfg(feature = "ecdsa")]
            Keys::Secp256K1(keys) => Verifier::Secp256K1(keys.verifier(algorithm)?),
            #[cfg(feature = "ecdsa")]
            Keys::Bp256r1(keys) => Verifier::Bp256r1(keys.verifier(algorithm)?),
            #[cfg(feature = "ecdsa")]
            Keys::Bp384r1(keys) => Verifier::Bp384r1(keys.verifier(algorithm)?),
            #[cfg(feature = "ecdsa")]
            Keys::Bp512r1(keys) => Verifier::Bp512r1(keys.verifier(algorithm)?),
            #[cfg(feature = "sm2")]
            Keys::SM2(key) => {
                let id = self.policy.sm2_signer_id.map_or(DEFAULT_SIGNER_ID, SM2SignerId);
                Verifier::SM2(KeyOnePassVerifier::with_context(key, algorithm, id)?)
            }
            #[cfg(feature = "mldsa")]
            Keys::MlDsa44(key) => Verifier::MlDsa44(serve(key, algorithm)?.ok_or(missing)?),
            #[cfg(feature = "mldsa")]
            Keys::MlDsa65(key) => Verifier::MlDsa65(serve(key, algorithm)?.ok_or(missing)?),
            #[cfg(feature = "mldsa")]
            Keys::MlDsa87(key) => Verifier::MlDsa87(serve(key, algorithm)?.ok_or(missing)?),
            #[cfg(feature = "rsa")]
            Keys::Rsa2048(keys) => Verifier::Rsa2048(keys.verifier(algorithm, sha1)?),
            #[cfg(feature = "rsa")]
            Keys::Rsa3072(keys) => Verifier::Rsa3072(keys.verifier(algorithm, sha1)?),
            #[cfg(feature = "rsa")]
            Keys::Rsa4096(keys) => Verifier::Rsa4096(keys.verifier(algorithm, sha1)?),
        })
    }
}
