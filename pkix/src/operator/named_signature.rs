//! What a signer whose algorithm is chosen at run time reads from the signature algorithm
//! identifier it is given: the identifier as the crate writes it, and the digest a CMS signer
//! pairs with the algorithm.

#[cfg(any(feature = "ecdsa", feature = "rsa"))]
use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512};
#[cfg(feature = "ecdsa")]
use bouncycastle_ec::P256;
#[cfg(feature = "ecdsa")]
use bouncycastle_ec::ecdsa::ECDSA;
#[cfg(feature = "eddsa")]
use bouncycastle_ec::ed448::Ed448;
#[cfg(feature = "eddsa")]
use bouncycastle_ec::ed25519::Ed25519;
#[cfg(feature = "sm2")]
use bouncycastle_ec::sm2::{SIG_LEN as SM2_SIG_LEN, SM2};
#[cfg(feature = "rsa")]
use bouncycastle_modexp::rsa::{Conventional, RSA2048, RSASSA_PKCS1_v1_5, RSASSA_PSS};
#[cfg(feature = "mldsa")]
use bouncycastle_pqc::mldsa::{
    MLDSA44, MLDSA44_SIG_LEN, MLDSA65, MLDSA65_SIG_LEN, MLDSA87, MLDSA87_SIG_LEN,
};
#[cfg(feature = "slhdsa")]
use bouncycastle_pqc::slhdsa::{
    SLHDSA_SHA2_128f, SLHDSA_SHA2_128f_SIG_LEN, SLHDSA_SHA2_128s, SLHDSA_SHA2_128s_SIG_LEN,
    SLHDSA_SHA2_192f, SLHDSA_SHA2_192f_SIG_LEN, SLHDSA_SHA2_192s, SLHDSA_SHA2_192s_SIG_LEN,
    SLHDSA_SHA2_256f, SLHDSA_SHA2_256f_SIG_LEN, SLHDSA_SHA2_256s, SLHDSA_SHA2_256s_SIG_LEN,
    SLHDSA_SHAKE_128f, SLHDSA_SHAKE_128f_SIG_LEN, SLHDSA_SHAKE_128s, SLHDSA_SHAKE_128s_SIG_LEN,
    SLHDSA_SHAKE_192f, SLHDSA_SHAKE_192f_SIG_LEN, SLHDSA_SHAKE_192s, SLHDSA_SHAKE_192s_SIG_LEN,
    SLHDSA_SHAKE_256f, SLHDSA_SHAKE_256f_SIG_LEN, SLHDSA_SHAKE_256s, SLHDSA_SHAKE_256s_SIG_LEN,
};

use crate::PKIXError;
use crate::operator::MAX_DIGEST_LEN;
#[cfg(any(feature = "ecdsa", feature = "mldsa", feature = "rsa", feature = "slhdsa"))]
use crate::operator::{PKIXSignatureAlgorithm, digest_out};
use crate::x509::AlgorithmIdentifier;

/// A signature algorithm one of the crate's bindings writes, found by its identifier.
// With no signature feature there is no binding to find, and so nothing that makes one.
#[cfg_attr(
    not(any(feature = "ecdsa", feature = "mldsa", feature = "rsa", feature = "slhdsa")),
    allow(dead_code)
)]
#[derive(Clone, Copy)]
pub(crate) struct NamedSignature {
    algorithm_identifier: fn() -> AlgorithmIdentifier<'static>,
    digest_algorithm_identifier: fn() -> Result<AlgorithmIdentifier<'static>, PKIXError>,
    content_digest_out: fn(&[u8], &mut [u8; MAX_DIGEST_LEN]) -> usize,
}

impl NamedSignature {
    /// `A`, if `algorithm` is what a signer under it writes as its own.
    #[cfg(any(feature = "ecdsa", feature = "mldsa", feature = "rsa", feature = "slhdsa"))]
    fn is<A: PKIXSignatureAlgorithm<SIG_LEN>, const SIG_LEN: usize>(
        algorithm: &AlgorithmIdentifier<'_>,
    ) -> Option<Self> {
        (*algorithm == A::algorithm_identifier()).then_some(NamedSignature {
            algorithm_identifier: A::algorithm_identifier,
            digest_algorithm_identifier: A::digest_algorithm_identifier,
            content_digest_out: digest_out::<A::Digest>,
        })
    }

    /// The algorithm `algorithm` names, a signature algorithm identifier as a signer writes
    /// it, parameters included; `None` if no binding the crate was built with writes it.
    ///
    /// An identifier does not depend on the curve or on the size of the modulus, so one of
    /// each stands for all: ECDSA with SHA-224, SHA-256, SHA-384 and SHA-512, Ed25519, Ed448,
    /// SM2 with SM3, ML-DSA-44, -65 and -87, RSASSA-PKCS1-v1_5 and RSASSA-PSS (MGF1 over the
    /// message hash, a salt of its length) with the same four hashes, and the twelve SLH-DSA
    /// parameter sets.
    pub(crate) fn of(algorithm: &AlgorithmIdentifier<'_>) -> Option<Self> {
        #[cfg(feature = "rsa")]
        type Pkcs1<H> = RSASSA_PKCS1_v1_5<RSA2048, H>;
        #[cfg(feature = "rsa")]
        type Pss<H> = RSASSA_PSS<RSA2048, H, Conventional>;
        let named = None;
        #[cfg(feature = "ecdsa")]
        let named = named
            .or_else(|| Self::is::<ECDSA<P256, SHA224>, 64>(algorithm))
            .or_else(|| Self::is::<ECDSA<P256, SHA256>, 64>(algorithm))
            .or_else(|| Self::is::<ECDSA<P256, SHA384>, 64>(algorithm))
            .or_else(|| Self::is::<ECDSA<P256, SHA512>, 64>(algorithm));
        #[cfg(feature = "sm2")]
        let named = named.or_else(|| Self::is::<SM2, SM2_SIG_LEN>(algorithm));
        #[cfg(feature = "eddsa")]
        let named = named
            .or_else(|| Self::is::<Ed25519, 64>(algorithm))
            .or_else(|| Self::is::<Ed448, 114>(algorithm));
        #[cfg(feature = "mldsa")]
        let named = named
            .or_else(|| Self::is::<MLDSA44, MLDSA44_SIG_LEN>(algorithm))
            .or_else(|| Self::is::<MLDSA65, MLDSA65_SIG_LEN>(algorithm))
            .or_else(|| Self::is::<MLDSA87, MLDSA87_SIG_LEN>(algorithm));
        #[cfg(feature = "slhdsa")]
        let named = named
            .or_else(|| Self::is::<SLHDSA_SHA2_128s, SLHDSA_SHA2_128s_SIG_LEN>(algorithm))
            .or_else(|| Self::is::<SLHDSA_SHA2_128f, SLHDSA_SHA2_128f_SIG_LEN>(algorithm))
            .or_else(|| Self::is::<SLHDSA_SHA2_192s, SLHDSA_SHA2_192s_SIG_LEN>(algorithm))
            .or_else(|| Self::is::<SLHDSA_SHA2_192f, SLHDSA_SHA2_192f_SIG_LEN>(algorithm))
            .or_else(|| Self::is::<SLHDSA_SHA2_256s, SLHDSA_SHA2_256s_SIG_LEN>(algorithm))
            .or_else(|| Self::is::<SLHDSA_SHA2_256f, SLHDSA_SHA2_256f_SIG_LEN>(algorithm))
            .or_else(|| Self::is::<SLHDSA_SHAKE_128s, SLHDSA_SHAKE_128s_SIG_LEN>(algorithm))
            .or_else(|| Self::is::<SLHDSA_SHAKE_128f, SLHDSA_SHAKE_128f_SIG_LEN>(algorithm))
            .or_else(|| Self::is::<SLHDSA_SHAKE_192s, SLHDSA_SHAKE_192s_SIG_LEN>(algorithm))
            .or_else(|| Self::is::<SLHDSA_SHAKE_192f, SLHDSA_SHAKE_192f_SIG_LEN>(algorithm))
            .or_else(|| Self::is::<SLHDSA_SHAKE_256s, SLHDSA_SHAKE_256s_SIG_LEN>(algorithm))
            .or_else(|| Self::is::<SLHDSA_SHAKE_256f, SLHDSA_SHAKE_256f_SIG_LEN>(algorithm));
        #[cfg(feature = "rsa")]
        let named = named
            .or_else(|| Self::is::<Pkcs1<SHA224>, 256>(algorithm))
            .or_else(|| Self::is::<Pkcs1<SHA256>, 256>(algorithm))
            .or_else(|| Self::is::<Pkcs1<SHA384>, 256>(algorithm))
            .or_else(|| Self::is::<Pkcs1<SHA512>, 256>(algorithm))
            .or_else(|| Self::is::<Pss<SHA224>, 256>(algorithm))
            .or_else(|| Self::is::<Pss<SHA256>, 256>(algorithm))
            .or_else(|| Self::is::<Pss<SHA384>, 256>(algorithm))
            .or_else(|| Self::is::<Pss<SHA512>, 256>(algorithm));
        #[cfg(not(any(
            feature = "ecdsa",
            feature = "mldsa",
            feature = "rsa",
            feature = "slhdsa"
        )))]
        let _ = algorithm;
        named
    }

    /// The identifier, which is the one [`of`](Self::of) was given.
    pub(crate) fn algorithm_identifier(&self) -> AlgorithmIdentifier<'static> {
        (self.algorithm_identifier)()
    }

    /// The digest algorithm's identifier, as [`ContentSigner::digest_algorithm_identifier`]
    /// gives it.
    ///
    /// [`ContentSigner::digest_algorithm_identifier`]: crate::operator::ContentSigner::digest_algorithm_identifier
    pub(crate) fn digest_algorithm_identifier(
        &self,
    ) -> Result<AlgorithmIdentifier<'static>, PKIXError> {
        (self.digest_algorithm_identifier)()
    }

    /// The digest of `content` into the front of `out`; returns its length.
    pub(crate) fn content_digest_out(
        &self,
        content: &[u8],
        out: &mut [u8; MAX_DIGEST_LEN],
    ) -> usize {
        (self.content_digest_out)(content, out)
    }
}
