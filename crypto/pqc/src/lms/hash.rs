//! The hash function H of an LMS parameter set (SP 800-208, Section 2.3), over the digest
//! crate's SHA-256 and SHAKE256.

use crate::lms::params::LMSHash;
use bouncycastle_core::hazmat::finish_token;
use bouncycastle_core::traits::{Hash, XOF};
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_digest::sha3::SHAKE256;

/// One computation of H in progress.
// A value lives on the stack for one hash, so the smaller state is not worth a box.
#[allow(clippy::large_enum_variant)]
pub(in crate::lms) enum H {
    /// SHA-256 and SHA-256/192.
    SHA256(SHA256),
    /// SHAKE256/256 and SHAKE256/192.
    SHAKE256(SHAKE256),
}

impl H {
    /// H with nothing absorbed.
    pub(in crate::lms) fn new(hash: LMSHash) -> Self {
        match hash {
            LMSHash::SHA256 | LMSHash::SHA256_192 => Self::SHA256(SHA256::new()),
            LMSHash::SHAKE256_256 | LMSHash::SHAKE256_192 => Self::SHAKE256(SHAKE256::new()),
        }
    }

    /// Absorbs the next part of the input.
    pub(in crate::lms) fn update(&mut self, data: &[u8]) {
        match self {
            Self::SHA256(hash) => hash.do_update(data),
            Self::SHAKE256(hash) => hash.do_update(data),
        }
    }

    /// The output, into `out`, whose length is the n of the function `self` was made for: all
    /// 32 bytes of SHA-256 or its leftmost 24, T192 of SP 800-208, Section 2.3, and
    /// SHAKE256(M, 256) or SHAKE256(M, 192). `self` is finished and is not used again.
    pub(in crate::lms) fn finish_into(&mut self, out: &mut [u8]) {
        match self {
            // A buffer shorter than the digest takes its leading bytes.
            Self::SHA256(hash) => hash.finish_into(&finish_token(), out),
            Self::SHAKE256(hash) => hash.finish_xof_into(&finish_token(), out),
        };
    }
}
