//! What both FrodoKEM modules' public keys hold and do: 𝑝𝑘 = 𝑠𝑒𝑒𝑑A ‖ 𝑏 (Section 8.1, step 10),
//! its encoding, its hash, which the key holds, and its `Debug`. Each module wraps it in a public key type of its own,
//! so that the key names its module's algorithm.

use crate::frodokem_common::params::FrodoKEMParams;
use crate::frodokem_common::{SEED_A_LEN, SHAKE};
use crate::key_id::fmt_private_key;
use bouncycastle_core::traits::{Hash, XOF, XOFSqueezer};
use bouncycastle_utils::secret::ZeroizablePrimitive;
use core::fmt;

/// 𝑝𝑘 = 𝑠𝑒𝑒𝑑A ‖ 𝑏, with its hash 𝑝𝑘ℎ.
pub(crate) struct PublicKeyInner<P: FrodoKEMParams> {
    /// 𝑠𝑒𝑒𝑑A, from which the public matrix A is generated.
    pub(crate) seed_A: [u8; SEED_A_LEN],
    /// 𝑏 = 𝑃𝑎𝑐𝑘(B), kept packed: every use reads its coefficients where they are.
    pub(crate) b: P::PackedMatrix,
    /// 𝑝𝑘ℎ = SHAKE(𝑠𝑒𝑒𝑑A ‖ 𝑏, 𝑙𝑒𝑛𝑠𝑒𝑐) of the two fields above, set by whatever filled them, or all
    /// zero in the all-zero key. Encapsulation reads it (Section 8.2, step 2) and `Debug` shows
    /// a fold of it; it is no part of the encoding.
    pub(crate) pkh: P::Sec,
}

impl<P: FrodoKEMParams> PublicKeyInner<P> {
    /// The all-zero key, to be filled by key generation.
    pub(crate) fn zeroized() -> Self {
        Self { seed_A: [0u8; SEED_A_LEN], b: P::PackedMatrix::ZEROED, pkh: P::Sec::ZEROED }
    }

    /// Back to the all-zero key.
    pub(crate) fn clear(&mut self) {
        self.seed_A = [0u8; SEED_A_LEN];
        self.b = P::PackedMatrix::ZEROED;
        self.pkh = P::Sec::ZEROED;
    }

    /// Copies `other` into this key, field by field, where it lies.
    pub(crate) fn copy_from(&mut self, other: &Self) {
        self.seed_A = other.seed_A;
        self.b.as_mut().copy_from_slice(other.b.as_ref());
        self.pkh = other.pkh;
    }

    /// 𝑝𝑘ℎ = SHAKE(𝑠𝑒𝑒𝑑A ‖ 𝑏, 𝑙𝑒𝑛𝑠𝑒𝑐) (Section 8.1, step 9; Section 8.2, step 2), computed: what
    /// fills the key stores it in `pkh`.
    pub(crate) fn compute_hash(&self) -> P::Sec {
        let mut pkh = P::Sec::ZEROED;
        let mut shake = SHAKE::new();
        shake.do_update(&self.seed_A);
        shake.do_update(self.b.as_ref());
        shake.into_squeezer().do_output_out(pkh.as_mut());
        pkh
    }

    /// 𝑝𝑘ℎ for encapsulation (Section 8.2, step 2): the one the key holds. The all-zero key
    /// holds none, and a public key has no filled check, so for it the hash is computed here:
    /// it encapsulates as the key the all-zero encoding decodes to does.
    pub(crate) fn hash_for_encaps(&self) -> P::Sec {
        if self.pkh.as_ref().iter().all(|&b| b == 0) { self.compute_hash() } else { self.pkh }
    }

    /// 𝑠𝑒𝑒𝑑A ‖ 𝑏 into `out`, which is `P::PK_LEN` long.
    pub(crate) fn encode_into(&self, out: &mut [u8]) {
        debug_assert_eq!(out.len(), P::PK_LEN);
        let (seed_A, b) = out.split_at_mut(SEED_A_LEN);
        seed_A.copy_from_slice(&self.seed_A);
        b.copy_from_slice(self.b.as_ref());
    }

    /// The inverse of [`Self::encode_into`], from `P::PK_LEN` bytes, into this key, with the
    /// hash of those bytes. Every byte string of that length is a public key. It asks no gate:
    /// with the `fips` feature the caller has.
    pub(crate) fn decode_into(&mut self, bytes: &[u8]) {
        debug_assert_eq!(bytes.len(), P::PK_LEN);
        let (seed_A, b) = bytes.split_at(SEED_A_LEN);
        self.seed_A.copy_from_slice(seed_A);
        self.b.as_mut().copy_from_slice(b);
        let mut shake = SHAKE::new();
        shake.do_update(bytes);
        shake.into_squeezer().do_output_out(self.pkh.as_mut());
    }

    /// The `Debug` of a public key type named `type_name`: the type, its parameter set and the
    /// identifier its private key shows, a 20-byte XOR fold of the 𝑝𝑘ℎ the key holds, or
    /// `no key` for the all-zero key. No hash is run for it.
    pub(crate) fn fmt_debug(&self, f: &mut fmt::Formatter<'_>, type_name: &str) -> fmt::Result {
        fmt_private_key(f, format_args!("{type_name}<{}>", P::ALG_NAME), self.pkh.as_ref())
    }
}

impl<P: FrodoKEMParams> Clone for PublicKeyInner<P> {
    fn clone(&self) -> Self {
        Self { seed_A: self.seed_A, b: self.b, pkh: self.pkh }
    }
}

impl<P: FrodoKEMParams> PartialEq for PublicKeyInner<P> {
    /// Over the encoding; 𝑝𝑘ℎ follows from it and is not compared.
    fn eq(&self, other: &Self) -> bool {
        self.seed_A == other.seed_A && self.b.as_ref() == other.b.as_ref()
    }
}

impl<P: FrodoKEMParams> Eq for PublicKeyInner<P> {}
