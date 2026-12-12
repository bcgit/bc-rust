//! A hash chosen at run time by the object identifier a message names it with.

use bouncycastle_core::traits::{AlgorithmOID, Hash};
use bouncycastle_digest::sha1::SHA1;
use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512};
use bouncycastle_digest::sha3::{SHA3_256, SHA3_384, SHA3_512, SHAKE128, SHAKE256};

use crate::asn1::Oid;
use crate::operator::MAX_DIGEST_LEN;
use crate::operator::oid::ID_SHAKE256_LEN;

/// A hash chosen by its object identifier.
#[derive(Clone)]
pub(crate) enum AnyDigest {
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
    pub(crate) fn new(algorithm: &Oid<'_>) -> Option<Self> {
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
        } else if names::<SHAKE256>(algorithm) || *algorithm == ID_SHAKE256_LEN {
            AnyDigest::Shake256(SHAKE256::new())
        } else {
            return None;
        })
    }

    pub(crate) fn is(&self, algorithm: &Oid<'_>) -> bool {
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
            AnyDigest::Shake256(_) => names::<SHAKE256>(algorithm) || *algorithm == ID_SHAKE256_LEN,
        }
    }

    pub(crate) fn do_update(&mut self, data: &[u8]) {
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
    pub(crate) fn digest_out(&self, out: &mut [u8; MAX_DIGEST_LEN]) -> usize {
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
