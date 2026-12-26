//! What both FrodoKEM modules' public keys hold and do: 𝑝𝑘 = 𝑠𝑒𝑒𝑑A ‖ 𝑏 (Section 8.1, step 10),
//! its encoding, its hash and its `Debug`. Each module wraps it in a public key type of its own,
//! so that the key names its module's algorithm.

use crate::frodokem_common::params::FrodoKEMParams;
use crate::frodokem_common::{SEED_A_LEN, SHAKE};
use crate::key_id::fmt_public_key_encoding;
use bouncycastle_core::traits::{Hash, XOF, XOFSqueezer};
use bouncycastle_utils::secret::ZeroizablePrimitive;
use core::fmt;

/// 𝑝𝑘 = 𝑠𝑒𝑒𝑑A ‖ 𝑏.
pub(crate) struct PublicKeyInner<P: FrodoKEMParams> {
    /// 𝑠𝑒𝑒𝑑A, from which the public matrix A is generated.
    pub(crate) seed_A: [u8; SEED_A_LEN],
    /// 𝑏 = 𝑃𝑎𝑐𝑘(B), kept packed: every use reads its coefficients where they are.
    pub(crate) b: P::PackedMatrix,
}

impl<P: FrodoKEMParams> PublicKeyInner<P> {
    /// The all-zero key, to be filled by key generation.
    pub(crate) fn zeroized() -> Self {
        Self { seed_A: [0u8; SEED_A_LEN], b: P::PackedMatrix::ZEROED }
    }

    /// Back to the all-zero key.
    pub(crate) fn clear(&mut self) {
        self.seed_A = [0u8; SEED_A_LEN];
        self.b = P::PackedMatrix::ZEROED;
    }

    /// Copies `other` into this key, field by field, where it lies.
    pub(crate) fn copy_from(&mut self, other: &Self) {
        self.seed_A = other.seed_A;
        self.b.as_mut().copy_from_slice(other.b.as_ref());
    }

    /// 𝑝𝑘ℎ = SHAKE(𝑠𝑒𝑒𝑑A ‖ 𝑏, 𝑙𝑒𝑛𝑠𝑒𝑐) (Section 8.1, step 9; Section 8.2, step 2).
    pub(crate) fn compute_hash(&self) -> P::Sec {
        let mut pkh = P::Sec::ZEROED;
        let mut shake = SHAKE::new();
        shake.do_update(&self.seed_A);
        shake.do_update(self.b.as_ref());
        shake.into_squeezer().do_output_out(pkh.as_mut());
        pkh
    }

    /// 𝑠𝑒𝑒𝑑A ‖ 𝑏 into `out`, which is `P::PK_LEN` long.
    pub(crate) fn encode_into(&self, out: &mut [u8]) {
        debug_assert_eq!(out.len(), P::PK_LEN);
        let (seed_A, b) = out.split_at_mut(SEED_A_LEN);
        seed_A.copy_from_slice(&self.seed_A);
        b.copy_from_slice(self.b.as_ref());
    }

    /// The inverse of [`Self::encode_into`], from `P::PK_LEN` bytes, into this key. Every byte
    /// string of that length is a public key.
    pub(crate) fn decode_into(&mut self, bytes: &[u8]) {
        debug_assert_eq!(bytes.len(), P::PK_LEN);
        let (seed_A, b) = bytes.split_at(SEED_A_LEN);
        self.seed_A.copy_from_slice(seed_A);
        self.b.as_mut().copy_from_slice(b);
    }

    /// The `Debug` of a public key type named `type_name`: the type, its parameter set and its
    /// identifier, a 20-byte XOR fold of the encoding 𝑠𝑒𝑒𝑑A ‖ 𝑏
    /// ([`bouncycastle_core::key_id::public_key_id`]). No hash is run for it.
    pub(crate) fn fmt_debug(&self, f: &mut fmt::Formatter<'_>, type_name: &str) -> fmt::Result {
        fmt_public_key_encoding(f, format_args!("{type_name}<{}>", P::ALG_NAME), |fold| {
            fold(&self.seed_A);
            fold(self.b.as_ref());
        })
    }
}

impl<P: FrodoKEMParams> Clone for PublicKeyInner<P> {
    fn clone(&self) -> Self {
        Self { seed_A: self.seed_A, b: self.b }
    }
}

impl<P: FrodoKEMParams> PartialEq for PublicKeyInner<P> {
    fn eq(&self, other: &Self) -> bool {
        self.seed_A == other.seed_A && self.b.as_ref() == other.b.as_ref()
    }
}

impl<P: FrodoKEMParams> Eq for PublicKeyInner<P> {}
