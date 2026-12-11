//! The content's digest under each algorithm a stream message names, kept as the content
//! passes: what the signed-data stream writer signs and its reader verifies.

use crate::any_digest::AnyDigest;
use crate::asn1::Oid;
use crate::operator::MAX_DIGEST_LEN;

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
