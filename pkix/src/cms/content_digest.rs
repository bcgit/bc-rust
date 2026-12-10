//! The content's digest under each algorithm a stream message names, kept as the content
//! passes: what the signed-data stream writer signs and its reader verifies.

use bouncycastle_core::traits::{AlgorithmOID, Hash};
use bouncycastle_digest::sha1::SHA1;
use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512};
use bouncycastle_digest::sha3::{SHA3_256, SHA3_384, SHA3_512, SHAKE128, SHAKE256};

use crate::asn1::Oid;
use crate::operator::MAX_DIGEST_LEN;

/// A hash chosen by its object identifier.
#[derive(Clone)]
enum AnyDigest {
    Sha1(SHA1),
    Sha224(SHA224),
    Sha256(SHA256),
    Sha384(SHA384),
    Sha512(SHA512),
    Sha3_256(SHA3_256),
    Sha3_384(SHA3_384),
    Sha3_512(SHA3_512),
    Shake128(SHAKE128),
    Shake256(SHAKE256),
}

/// Whether `algorithm` is `H`'s identifier. `AlgorithmOID::OID_DER` is the whole TLV, whose
/// contents follow a one-byte tag and, for every hash here, a one-byte length.
fn names<H: AlgorithmOID>(algorithm: &Oid<'_>) -> bool {
    Oid::new(H::OID_DER.get(2..).unwrap_or(&[])).is_ok_and(|oid| *algorithm == oid)
}

impl AnyDigest {
    /// The hash `algorithm` names, if it is one of these.
    fn new(algorithm: &Oid<'_>) -> Option<Self> {
        Some(if names::<SHA1>(algorithm) {
            AnyDigest::Sha1(SHA1::new())
        } else if names::<SHA224>(algorithm) {
            AnyDigest::Sha224(SHA224::new())
        } else if names::<SHA256>(algorithm) {
            AnyDigest::Sha256(SHA256::new())
        } else if names::<SHA384>(algorithm) {
            AnyDigest::Sha384(SHA384::new())
        } else if names::<SHA512>(algorithm) {
            AnyDigest::Sha512(SHA512::new())
        } else if names::<SHA3_256>(algorithm) {
            AnyDigest::Sha3_256(SHA3_256::new())
        } else if names::<SHA3_384>(algorithm) {
            AnyDigest::Sha3_384(SHA3_384::new())
        } else if names::<SHA3_512>(algorithm) {
            AnyDigest::Sha3_512(SHA3_512::new())
        } else if names::<SHAKE128>(algorithm) {
            AnyDigest::Shake128(SHAKE128::new())
        } else if names::<SHAKE256>(algorithm) {
            AnyDigest::Shake256(SHAKE256::new())
        } else {
            return None;
        })
    }

    fn is(&self, algorithm: &Oid<'_>) -> bool {
        match self {
            AnyDigest::Sha1(_) => names::<SHA1>(algorithm),
            AnyDigest::Sha224(_) => names::<SHA224>(algorithm),
            AnyDigest::Sha256(_) => names::<SHA256>(algorithm),
            AnyDigest::Sha384(_) => names::<SHA384>(algorithm),
            AnyDigest::Sha512(_) => names::<SHA512>(algorithm),
            AnyDigest::Sha3_256(_) => names::<SHA3_256>(algorithm),
            AnyDigest::Sha3_384(_) => names::<SHA3_384>(algorithm),
            AnyDigest::Sha3_512(_) => names::<SHA3_512>(algorithm),
            AnyDigest::Shake128(_) => names::<SHAKE128>(algorithm),
            AnyDigest::Shake256(_) => names::<SHAKE256>(algorithm),
        }
    }

    fn do_update(&mut self, data: &[u8]) {
        match self {
            AnyDigest::Sha1(h) => h.do_update(data),
            AnyDigest::Sha224(h) => h.do_update(data),
            AnyDigest::Sha256(h) => h.do_update(data),
            AnyDigest::Sha384(h) => h.do_update(data),
            AnyDigest::Sha512(h) => h.do_update(data),
            AnyDigest::Sha3_256(h) => h.do_update(data),
            AnyDigest::Sha3_384(h) => h.do_update(data),
            AnyDigest::Sha3_512(h) => h.do_update(data),
            AnyDigest::Shake128(h) => h.do_update(data),
            AnyDigest::Shake256(h) => h.do_update(data),
        }
    }

    /// The digest of what has been taken so far, which more may follow.
    fn digest_out(&self, out: &mut [u8; MAX_DIGEST_LEN]) -> usize {
        fn of<H: Hash + Clone>(hash: &H, out: &mut [u8; MAX_DIGEST_LEN]) -> usize {
            let len = hash.output_len().min(MAX_DIGEST_LEN);
            hash.clone().do_final_out(out.get_mut(..len).unwrap_or_default())
        }
        match self {
            AnyDigest::Sha1(h) => of(h, out),
            AnyDigest::Sha224(h) => of(h, out),
            AnyDigest::Sha256(h) => of(h, out),
            AnyDigest::Sha384(h) => of(h, out),
            AnyDigest::Sha512(h) => of(h, out),
            AnyDigest::Sha3_256(h) => of(h, out),
            AnyDigest::Sha3_384(h) => of(h, out),
            AnyDigest::Sha3_512(h) => of(h, out),
            AnyDigest::Shake128(h) => of(h, out),
            AnyDigest::Shake256(h) => of(h, out),
        }
    }
}

/// The digests kept at once: a message's signers seldom name more than one algorithm.
pub(in crate::cms) const MAX_CONTENT_DIGESTS: usize = 4;

/// The content's digest under up to [`MAX_CONTENT_DIGESTS`] algorithms. An algorithm that
/// is none of the hashes here, or one past the fourth, is not kept: a signer that names it
/// is signed or verified with a digest the caller computes.
#[derive(Clone, Default)]
pub(in crate::cms) struct ContentDigests {
    digests: [Option<AnyDigest>; MAX_CONTENT_DIGESTS],
}

impl ContentDigests {
    /// Starts the digest under `algorithm`, unless it is kept already.
    pub(in crate::cms) fn add(&mut self, algorithm: &Oid<'_>) {
        if self.digests.iter().flatten().any(|digest| digest.is(algorithm)) {
            return;
        }
        if let Some(slot) = self.digests.iter_mut().find(|slot| slot.is_none()) {
            *slot = AnyDigest::new(algorithm);
        }
    }

    /// Takes the next of the content.
    pub(in crate::cms) fn do_update(&mut self, content: &[u8]) {
        for digest in self.digests.iter_mut().flatten() {
            digest.do_update(content);
        }
    }

    /// The digest under `algorithm` of the content taken so far, into the front of `out`,
    /// if it is kept.
    pub(in crate::cms) fn digest_out(
        &self,
        algorithm: &Oid<'_>,
        out: &mut [u8; MAX_DIGEST_LEN],
    ) -> Option<usize> {
        let digest = self.digests.iter().flatten().find(|digest| digest.is(algorithm))?;
        Some(digest.digest_out(out))
    }
}
