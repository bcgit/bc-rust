//! A keyed block permutation with its two directions swapped: the key state of
//! [`KW_INV`](crate::modes::KW_INV) and [`KWP_INV`](crate::modes::KWP_INV), key wrap whose
//! designated cipher function is the inverse cipher (NIST SP 800-38F Sec 5.1).
//!
//! [`InverseCipher<P>`]'s `encrypt_*` methods are `P`'s `decrypt_*` and the other way round, so
//! a key-wrap worker over it computes `CIPH_K` with `P`'s inverse cipher. Reach for it through
//! the `KW_INV` / `KWP_INV` keys (`AES128Key<KW_INV>` and so on); it is public so that the
//! workers those keys hand out, `KWWorker<'k, InverseCipher<P>, Dir>`, can be named.
//!
//! # 🚨 Security Considerations 🚨
//!
//! Swapping the directions is only meaningful where a specification lets either one be the
//! designated cipher function, as SP 800-38F Sec 5.1 does for KW and KWP. The adapter is the key
//! state of those two modes and no more: it expands no key, so no key type of this crate can be
//! built over it, and the only names it has are the key wraps' ([`KWNames`]).

use crate::modes::{KWInvNames, KWNames};
use bouncycastle_core::hazmat::BlockPermutation;
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::Algorithm;

/// The keyed permutation `P` with its forward and inverse directions swapped. See the
/// [module docs](self).
///
/// Equality is `P`'s, and so is the zeroization of the key schedule: the adapter holds `P` and
/// nothing else.
#[derive(Clone, PartialEq, Eq)]
pub struct InverseCipher<P> {
    perm: P,
}

impl<P> InverseCipher<P> {
    /// Over an already-keyed permutation, which it takes ownership of.
    pub fn new(perm: P) -> Self {
        Self { perm }
    }
}

impl<P: Algorithm> Algorithm for InverseCipher<P> {
    const ALG_NAME: &'static str = P::ALG_NAME;
    // The same key drives both directions, and the inverse of a strong pseudorandom permutation
    // is one too.
    const MAX_SECURITY_STRENGTH: SecurityStrength = P::MAX_SECURITY_STRENGTH;
}

impl<P, const BLOCK_LEN: usize> BlockPermutation<BLOCK_LEN> for InverseCipher<P>
where
    P: BlockPermutation<BLOCK_LEN>,
{
    /// `P`'s policy, unchanged: a permutation this library lets decrypt only (two-key TDEA) must
    /// not gain a wrapper by having its directions swapped.
    const DECRYPT_ONLY: bool = P::DECRYPT_ONLY;

    /// `CIPH_K` with the inverse cipher designated: `P`'s inverse cipher function.
    fn encrypt_block(&self, block: &mut [u8; BLOCK_LEN]) {
        self.perm.decrypt_block(block);
    }

    /// `CIPH⁻¹_K` with the inverse cipher designated: `P`'s forward cipher function.
    fn decrypt_block(&self, block: &mut [u8; BLOCK_LEN]) {
        self.perm.encrypt_block(block);
    }

    /// `P::decrypt_2blocks`.
    fn encrypt_2blocks(&self, blocks: &mut [[u8; BLOCK_LEN]; 2]) {
        self.perm.decrypt_2blocks(blocks);
    }

    /// `P::encrypt_2blocks`.
    fn decrypt_2blocks(&self, blocks: &mut [[u8; BLOCK_LEN]; 2]) {
        self.perm.encrypt_2blocks(blocks);
    }

    /// `P::decrypt_4blocks`.
    fn encrypt_4blocks(&self, blocks: &mut [[u8; BLOCK_LEN]; 4]) {
        self.perm.decrypt_4blocks(blocks);
    }

    /// `P::encrypt_4blocks`.
    fn decrypt_4blocks(&self, blocks: &mut [[u8; BLOCK_LEN]; 4]) {
        self.perm.encrypt_4blocks(blocks);
    }

    /// `P`'s check, unchanged.
    fn assert_operational(&self) {
        self.perm.assert_operational();
    }
}

/// The key-wrap names are `P`'s inverse-cipher ones: what a `KW_INV` or `KWP_INV` worker reports.
impl<P: KWInvNames> KWNames for InverseCipher<P> {
    const KW_ALG_NAME: &'static str = P::KW_INV_ALG_NAME;
    const KWP_ALG_NAME: &'static str = P::KWP_INV_ALG_NAME;
}
