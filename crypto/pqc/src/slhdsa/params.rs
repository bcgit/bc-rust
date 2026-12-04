//! The twelve SLH-DSA parameter sets of FIPS 205, Table 2, as a sealed trait with one type per set.
//!
//! Each set assigns 𝑛, ℎ, 𝑑, ℎ′, 𝑎, 𝑘, 𝑙𝑔𝑤 and 𝑚. Everything else is a function of those, written
//! once as a defaulted associated const, and the values Table 2 also tabulates (ℎ′, 𝑚 and the key
//! and signature sizes) are checked against the derivations at compile time and in `tests`.

#![allow(non_upper_case_globals)]

use crate::slhdsa::hash_suite::{HashSuite, Sha2Cat1, Sha2Cat3_5, Shake};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_utils::secret::{NoPadding, ZeroizablePrimitive};

/// The name of SLH-DSA-SHA2-128s, as reported by `Algorithm::ALG_NAME`.
pub const SLH_DSA_SHA2_128s_NAME: &str = "SLH-DSA-SHA2-128s";
/// The name of SLH-DSA-SHA2-128f.
pub const SLH_DSA_SHA2_128f_NAME: &str = "SLH-DSA-SHA2-128f";
/// The name of SLH-DSA-SHA2-192s.
pub const SLH_DSA_SHA2_192s_NAME: &str = "SLH-DSA-SHA2-192s";
/// The name of SLH-DSA-SHA2-192f.
pub const SLH_DSA_SHA2_192f_NAME: &str = "SLH-DSA-SHA2-192f";
/// The name of SLH-DSA-SHA2-256s.
pub const SLH_DSA_SHA2_256s_NAME: &str = "SLH-DSA-SHA2-256s";
/// The name of SLH-DSA-SHA2-256f.
pub const SLH_DSA_SHA2_256f_NAME: &str = "SLH-DSA-SHA2-256f";
/// The name of SLH-DSA-SHAKE-128s.
pub const SLH_DSA_SHAKE_128s_NAME: &str = "SLH-DSA-SHAKE-128s";
/// The name of SLH-DSA-SHAKE-128f.
pub const SLH_DSA_SHAKE_128f_NAME: &str = "SLH-DSA-SHAKE-128f";
/// The name of SLH-DSA-SHAKE-192s.
pub const SLH_DSA_SHAKE_192s_NAME: &str = "SLH-DSA-SHAKE-192s";
/// The name of SLH-DSA-SHAKE-192f.
pub const SLH_DSA_SHAKE_192f_NAME: &str = "SLH-DSA-SHAKE-192f";
/// The name of SLH-DSA-SHAKE-256s.
pub const SLH_DSA_SHAKE_256s_NAME: &str = "SLH-DSA-SHAKE-256s";
/// The name of SLH-DSA-SHAKE-256f.
pub const SLH_DSA_SHAKE_256f_NAME: &str = "SLH-DSA-SHAKE-256f";

/// FIPS 205, Algorithm 1 (gen_len2): 𝑙𝑒𝑛2 (Equation 5.3) without floating point.
///
/// Section 3.1 recommends precomputing it and notes that "for all parameter sets in this standard,
/// 𝑙𝑒𝑛2 is 3"; it is evaluated once per set at compile time, and [`SLHDSAParams`] asserts the 3.
pub(in crate::slhdsa) const fn gen_len2(n: usize, lg_w: usize) -> usize {
    let w = 1 << lg_w; // line 1: 𝑤 ← 2^𝑙𝑔𝑤 (Equation 5.1)
    #[allow(clippy::manual_div_ceil)] // the spec's own formula
    let len1 = (8 * n + lg_w - 1) / lg_w; // line 2: 𝑙𝑒𝑛1 ← ⌊(8⋅𝑛 + 𝑙𝑔𝑤 − 1)/𝑙𝑔𝑤⌋ (Equation 5.2)
    let max_checksum = len1 * (w - 1); // line 3
    let mut len2 = 1; // line 4
    let mut capacity = w; // line 5
    while capacity <= max_checksum {
        // line 6
        len2 += 1; // line 7
        capacity *= w; // line 8
    }
    len2 // line 10
}

/// The largest 𝑛 of any parameter set, which sizes the scratch buffers that hold a node or two.
pub(in crate::slhdsa) const MAX_N: usize = 32;

/// A fixed-size byte buffer whose length depends on the parameter set.
///
/// [`ZeroizablePrimitive`] supplies the all-zero value, since `Default` for arrays stops at 32
/// elements; [`NoPadding`] lets a `Secret` of one compare in constant time.
pub trait ByteBuffer: ZeroizablePrimitive + NoPadding + AsRef<[u8]> + AsMut<[u8]> {}
impl<const N: usize> ByteBuffer for [u8; N] {}

mod sealed {
    /// Prevents a new SLH-DSA parameter set from being defined outside this module.
    pub trait Sealed {}
}

/// One SLH-DSA parameter set: the values of FIPS 205, Table 2, the instantiation of its hash
/// functions (Section 11.1 or 11.2), and the sizes they determine.
///
/// Sealed: the twelve marker types in this module are the only implementations.
pub trait SLHDSAParams: sealed::Sealed + 'static {
    /* FIPS 205, Table 2: the values assigned by each parameter set. */

    /// 𝑛, the security parameter: the length in bytes of a seed, a hash output and a node.
    const n: usize;
    /// ℎ, the total height of the hypertree.
    const h: usize;
    /// 𝑑, the number of layers of the hypertree.
    const d: usize;
    /// ℎ′, the height of each XMSS tree.
    const h_prime: usize;
    /// 𝑎, the height of each FORS tree.
    const a: usize;
    /// 𝑘, the number of FORS trees.
    const k: usize;
    /// 𝑙𝑔𝑤, the number of bits encoded by each WOTS+ hash chain.
    const lg_w: usize;
    /// 𝑚, the length in bytes of the message digest H_msg.
    const m: usize;

    /* Algorithm metadata */

    /// The algorithm name, as reported by `Algorithm::ALG_NAME`.
    const ALG_NAME: &'static str;
    /// The strength of the set's security category (FIPS 205, Section 11: 𝑛 = 16 is category 1,
    /// 24 is category 3, 32 is category 5), as reported by `Algorithm::MAX_SECURITY_STRENGTH`.
    const MAX_SECURITY_STRENGTH: SecurityStrength;
    /// The OID in component form, as reported by `AlgorithmOID::OID`.
    const OID: &'static [u32];
    /// The DER encoding of [`SLHDSAParams::OID`], as reported by `AlgorithmOID::OID_DER`.
    const OID_DER: &'static [u8];

    /* Derived. Never written out per parameter set. */

    /// 𝑤 = 2^𝑙𝑔𝑤 (FIPS 205, Equation 5.1).
    const w: usize = 1 << Self::lg_w;
    /// 𝑙𝑒𝑛1 = ⌈8𝑛/𝑙𝑔𝑤⌉ (Equation 5.2), computed as Algorithm 1, line 2 does.
    #[allow(clippy::manual_div_ceil)]
    const len1: usize = (8 * Self::n + Self::lg_w - 1) / Self::lg_w;
    /// 𝑙𝑒𝑛2 (Equation 5.3), by Algorithm 1.
    const len2: usize = gen_len2(Self::n, Self::lg_w);
    /// 𝑙𝑒𝑛 = 𝑙𝑒𝑛1 + 𝑙𝑒𝑛2 (Equation 5.4), the number of WOTS+ hash chains.
    const len: usize = Self::len1 + Self::len2;

    /// The length of the 𝑚𝑑 part of the digest: ⌈𝑘⋅𝑎/8⌉ (Algorithm 19, line 6).
    const MD_LEN: usize = (Self::k * Self::a).div_ceil(8);
    /// The length of the 𝑖𝑑𝑥𝑡𝑟𝑒𝑒 part of the digest: ⌈(ℎ − ℎ/𝑑)/8⌉ (Algorithm 19, line 7).
    const IDX_TREE_LEN: usize = (Self::h - Self::h / Self::d).div_ceil(8);
    /// The length of the 𝑖𝑑𝑥𝑙𝑒𝑎𝑓 part of the digest: ⌈ℎ/(8𝑑)⌉ (Algorithm 19, line 8).
    const IDX_LEAF_LEN: usize = Self::h.div_ceil(8 * Self::d);

    /// The length of an encoded public key, PK.seed ∥ PK.root (FIPS 205, Figure 16).
    const PK_LEN: usize = 2 * Self::n;
    /// The length of an encoded private key, SK.seed ∥ SK.prf ∥ PK.seed ∥ PK.root (Figure 15).
    const SK_LEN: usize = 4 * Self::n;
    /// The length of a signature: Algorithm 20, line 1 rejects any other than
    /// (1 + 𝑘(1 + 𝑎) + ℎ + 𝑑⋅𝑙𝑒𝑛)⋅𝑛.
    const SIG_LEN: usize = (1 + Self::k * (1 + Self::a) + Self::h + Self::d * Self::len) * Self::n;
    /// The length of a FORS signature, 𝑘 trees of a secret value and 𝑎 authentication nodes
    /// (Figure 14): SIG[𝑛 ∶ (1 + 𝑘(1 + 𝑎))⋅𝑛] in Algorithm 20, line 6.
    const SIG_FORS_LEN: usize = Self::k * (1 + Self::a) * Self::n;
    /// The length of one XMSS signature, a WOTS+ signature and ℎ′ authentication nodes
    /// (Figure 11): (ℎ′ + 𝑙𝑒𝑛)⋅𝑛.
    const SIG_XMSS_LEN: usize = (Self::h_prime + Self::len) * Self::n;

    /* Types whose size depends on the parameter set. */

    /// The instantiation of PRF_msg, H_msg, PRF, T_ℓ, H and F (FIPS 205, Section 11).
    type Hash: HashSuite;
    /// `[u8; n]`: a seed, a PRF key, a node or a hash output.
    type Seed: ByteBuffer;
    /// `[u8; m]`: the message digest H_msg.
    type Digest: ByteBuffer;
}

/// Compile-time checks of each parameter set's assigned values against what FIPS 205 derives
/// from them, evaluated once per set below.
const fn check_params<P: SLHDSAParams>() {
    // Table 2's ℎ′ column is ℎ/𝑑, with 𝑑 dividing ℎ.
    assert!(P::h_prime * P::d == P::h);
    // The node scratch buffers are sized on the largest 𝑛.
    assert!(P::n <= MAX_N);
    // Section 3.1: "For all parameter sets in this standard, 𝑙𝑒𝑛2 is 3." The WOTS+ checksum
    // encoding (Algorithm 7, lines 6-7) is sized on this.
    assert!(P::len2 == 3);
    // Table 2's 𝑚 is exactly the three parts Algorithm 19, lines 6-8 read from the digest.
    assert!(P::m == P::MD_LEN + P::IDX_TREE_LEN + P::IDX_LEAF_LEN);
    // toInt into a u64 (𝑖𝑑𝑥𝑡𝑟𝑒𝑒) and a u32 (𝑖𝑑𝑥𝑙𝑒𝑎𝑓) holds every set's indices.
    assert!(P::h - P::h_prime <= 64 && P::IDX_TREE_LEN <= 8);
    assert!(P::h_prime <= 32 && P::IDX_LEAF_LEN <= 4);
}

const _: () = check_params::<SLHDSA_SHA2_128sParams>();
const _: () = check_params::<SLHDSA_SHA2_128fParams>();
const _: () = check_params::<SLHDSA_SHA2_192sParams>();
const _: () = check_params::<SLHDSA_SHA2_192fParams>();
const _: () = check_params::<SLHDSA_SHA2_256sParams>();
const _: () = check_params::<SLHDSA_SHA2_256fParams>();
const _: () = check_params::<SLHDSA_SHAKE_128sParams>();
const _: () = check_params::<SLHDSA_SHAKE_128fParams>();
const _: () = check_params::<SLHDSA_SHAKE_192sParams>();
const _: () = check_params::<SLHDSA_SHAKE_192fParams>();
const _: () = check_params::<SLHDSA_SHAKE_256sParams>();
const _: () = check_params::<SLHDSA_SHAKE_256fParams>();

/// The DER encoding of `{ sigAlgs last }`, sigAlgs being 2.16.840.1.101.3.4.3 in the NIST
/// Computer Security Objects Register.
const fn sig_algs_oid_der(last: u8) -> [u8; 11] {
    [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, last]
}

/* The twelve parameter sets. The OIDs are the NIST CSOR's id-slh-dsa-* { sigAlgs 20 } through
 * { sigAlgs 31 }. */

/// The SLH-DSA-SHA2-128s parameter set (FIPS 205, Table 2).
#[allow(non_camel_case_types)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SLHDSA_SHA2_128sParams;
/// The SLH-DSA-SHA2-128f parameter set (FIPS 205, Table 2).
#[allow(non_camel_case_types)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SLHDSA_SHA2_128fParams;
/// The SLH-DSA-SHA2-192s parameter set (FIPS 205, Table 2).
#[allow(non_camel_case_types)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SLHDSA_SHA2_192sParams;
/// The SLH-DSA-SHA2-192f parameter set (FIPS 205, Table 2).
#[allow(non_camel_case_types)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SLHDSA_SHA2_192fParams;
/// The SLH-DSA-SHA2-256s parameter set (FIPS 205, Table 2).
#[allow(non_camel_case_types)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SLHDSA_SHA2_256sParams;
/// The SLH-DSA-SHA2-256f parameter set (FIPS 205, Table 2).
#[allow(non_camel_case_types)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SLHDSA_SHA2_256fParams;
/// The SLH-DSA-SHAKE-128s parameter set (FIPS 205, Table 2).
#[allow(non_camel_case_types)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SLHDSA_SHAKE_128sParams;
/// The SLH-DSA-SHAKE-128f parameter set (FIPS 205, Table 2).
#[allow(non_camel_case_types)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SLHDSA_SHAKE_128fParams;
/// The SLH-DSA-SHAKE-192s parameter set (FIPS 205, Table 2).
#[allow(non_camel_case_types)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SLHDSA_SHAKE_192sParams;
/// The SLH-DSA-SHAKE-192f parameter set (FIPS 205, Table 2).
#[allow(non_camel_case_types)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SLHDSA_SHAKE_192fParams;
/// The SLH-DSA-SHAKE-256s parameter set (FIPS 205, Table 2).
#[allow(non_camel_case_types)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SLHDSA_SHAKE_256sParams;
/// The SLH-DSA-SHAKE-256f parameter set (FIPS 205, Table 2).
#[allow(non_camel_case_types)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SLHDSA_SHAKE_256fParams;

impl sealed::Sealed for SLHDSA_SHA2_128sParams {}
impl sealed::Sealed for SLHDSA_SHA2_128fParams {}
impl sealed::Sealed for SLHDSA_SHA2_192sParams {}
impl sealed::Sealed for SLHDSA_SHA2_192fParams {}
impl sealed::Sealed for SLHDSA_SHA2_256sParams {}
impl sealed::Sealed for SLHDSA_SHA2_256fParams {}
impl sealed::Sealed for SLHDSA_SHAKE_128sParams {}
impl sealed::Sealed for SLHDSA_SHAKE_128fParams {}
impl sealed::Sealed for SLHDSA_SHAKE_192sParams {}
impl sealed::Sealed for SLHDSA_SHAKE_192fParams {}
impl sealed::Sealed for SLHDSA_SHAKE_256sParams {}
impl sealed::Sealed for SLHDSA_SHAKE_256fParams {}

// FIPS 205, Section 11: the SHA2 sets use Section 11.2.1 if 𝑛 = 16 and Section 11.2.2 if 𝑛 = 24
// or 32; the SHAKE sets use Section 11.1.

impl SLHDSAParams for SLHDSA_SHA2_128sParams {
    const n: usize = 16;
    const h: usize = 63;
    const d: usize = 7;
    const h_prime: usize = 9;
    const a: usize = 12;
    const k: usize = 14;
    const lg_w: usize = 4;
    const m: usize = 30;

    const ALG_NAME: &'static str = SLH_DSA_SHA2_128s_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_128bit;
    /// id-slh-dsa-sha2-128s { sigAlgs 20 }
    const OID: &'static [u32] = &[2, 16, 840, 1, 101, 3, 4, 3, 20];
    const OID_DER: &'static [u8] = &sig_algs_oid_der(20);

    type Hash = Sha2Cat1;
    type Seed = [u8; 16];
    type Digest = [u8; 30];
}

impl SLHDSAParams for SLHDSA_SHA2_128fParams {
    const n: usize = 16;
    const h: usize = 66;
    const d: usize = 22;
    const h_prime: usize = 3;
    const a: usize = 6;
    const k: usize = 33;
    const lg_w: usize = 4;
    const m: usize = 34;

    const ALG_NAME: &'static str = SLH_DSA_SHA2_128f_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_128bit;
    /// id-slh-dsa-sha2-128f { sigAlgs 21 }
    const OID: &'static [u32] = &[2, 16, 840, 1, 101, 3, 4, 3, 21];
    const OID_DER: &'static [u8] = &sig_algs_oid_der(21);

    type Hash = Sha2Cat1;
    type Seed = [u8; 16];
    type Digest = [u8; 34];
}

impl SLHDSAParams for SLHDSA_SHA2_192sParams {
    const n: usize = 24;
    const h: usize = 63;
    const d: usize = 7;
    const h_prime: usize = 9;
    const a: usize = 14;
    const k: usize = 17;
    const lg_w: usize = 4;
    const m: usize = 39;

    const ALG_NAME: &'static str = SLH_DSA_SHA2_192s_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_192bit;
    /// id-slh-dsa-sha2-192s { sigAlgs 22 }
    const OID: &'static [u32] = &[2, 16, 840, 1, 101, 3, 4, 3, 22];
    const OID_DER: &'static [u8] = &sig_algs_oid_der(22);

    type Hash = Sha2Cat3_5;
    type Seed = [u8; 24];
    type Digest = [u8; 39];
}

impl SLHDSAParams for SLHDSA_SHA2_192fParams {
    const n: usize = 24;
    const h: usize = 66;
    const d: usize = 22;
    const h_prime: usize = 3;
    const a: usize = 8;
    const k: usize = 33;
    const lg_w: usize = 4;
    const m: usize = 42;

    const ALG_NAME: &'static str = SLH_DSA_SHA2_192f_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_192bit;
    /// id-slh-dsa-sha2-192f { sigAlgs 23 }
    const OID: &'static [u32] = &[2, 16, 840, 1, 101, 3, 4, 3, 23];
    const OID_DER: &'static [u8] = &sig_algs_oid_der(23);

    type Hash = Sha2Cat3_5;
    type Seed = [u8; 24];
    type Digest = [u8; 42];
}

impl SLHDSAParams for SLHDSA_SHA2_256sParams {
    const n: usize = 32;
    const h: usize = 64;
    const d: usize = 8;
    const h_prime: usize = 8;
    const a: usize = 14;
    const k: usize = 22;
    const lg_w: usize = 4;
    const m: usize = 47;

    const ALG_NAME: &'static str = SLH_DSA_SHA2_256s_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_256bit;
    /// id-slh-dsa-sha2-256s { sigAlgs 24 }
    const OID: &'static [u32] = &[2, 16, 840, 1, 101, 3, 4, 3, 24];
    const OID_DER: &'static [u8] = &sig_algs_oid_der(24);

    type Hash = Sha2Cat3_5;
    type Seed = [u8; 32];
    type Digest = [u8; 47];
}

impl SLHDSAParams for SLHDSA_SHA2_256fParams {
    const n: usize = 32;
    const h: usize = 68;
    const d: usize = 17;
    const h_prime: usize = 4;
    const a: usize = 9;
    const k: usize = 35;
    const lg_w: usize = 4;
    const m: usize = 49;

    const ALG_NAME: &'static str = SLH_DSA_SHA2_256f_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_256bit;
    /// id-slh-dsa-sha2-256f { sigAlgs 25 }
    const OID: &'static [u32] = &[2, 16, 840, 1, 101, 3, 4, 3, 25];
    const OID_DER: &'static [u8] = &sig_algs_oid_der(25);

    type Hash = Sha2Cat3_5;
    type Seed = [u8; 32];
    type Digest = [u8; 49];
}

impl SLHDSAParams for SLHDSA_SHAKE_128sParams {
    const n: usize = 16;
    const h: usize = 63;
    const d: usize = 7;
    const h_prime: usize = 9;
    const a: usize = 12;
    const k: usize = 14;
    const lg_w: usize = 4;
    const m: usize = 30;

    const ALG_NAME: &'static str = SLH_DSA_SHAKE_128s_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_128bit;
    /// id-slh-dsa-shake-128s { sigAlgs 26 }
    const OID: &'static [u32] = &[2, 16, 840, 1, 101, 3, 4, 3, 26];
    const OID_DER: &'static [u8] = &sig_algs_oid_der(26);

    type Hash = Shake;
    type Seed = [u8; 16];
    type Digest = [u8; 30];
}

impl SLHDSAParams for SLHDSA_SHAKE_128fParams {
    const n: usize = 16;
    const h: usize = 66;
    const d: usize = 22;
    const h_prime: usize = 3;
    const a: usize = 6;
    const k: usize = 33;
    const lg_w: usize = 4;
    const m: usize = 34;

    const ALG_NAME: &'static str = SLH_DSA_SHAKE_128f_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_128bit;
    /// id-slh-dsa-shake-128f { sigAlgs 27 }
    const OID: &'static [u32] = &[2, 16, 840, 1, 101, 3, 4, 3, 27];
    const OID_DER: &'static [u8] = &sig_algs_oid_der(27);

    type Hash = Shake;
    type Seed = [u8; 16];
    type Digest = [u8; 34];
}

impl SLHDSAParams for SLHDSA_SHAKE_192sParams {
    const n: usize = 24;
    const h: usize = 63;
    const d: usize = 7;
    const h_prime: usize = 9;
    const a: usize = 14;
    const k: usize = 17;
    const lg_w: usize = 4;
    const m: usize = 39;

    const ALG_NAME: &'static str = SLH_DSA_SHAKE_192s_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_192bit;
    /// id-slh-dsa-shake-192s { sigAlgs 28 }
    const OID: &'static [u32] = &[2, 16, 840, 1, 101, 3, 4, 3, 28];
    const OID_DER: &'static [u8] = &sig_algs_oid_der(28);

    type Hash = Shake;
    type Seed = [u8; 24];
    type Digest = [u8; 39];
}

impl SLHDSAParams for SLHDSA_SHAKE_192fParams {
    const n: usize = 24;
    const h: usize = 66;
    const d: usize = 22;
    const h_prime: usize = 3;
    const a: usize = 8;
    const k: usize = 33;
    const lg_w: usize = 4;
    const m: usize = 42;

    const ALG_NAME: &'static str = SLH_DSA_SHAKE_192f_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_192bit;
    /// id-slh-dsa-shake-192f { sigAlgs 29 }
    const OID: &'static [u32] = &[2, 16, 840, 1, 101, 3, 4, 3, 29];
    const OID_DER: &'static [u8] = &sig_algs_oid_der(29);

    type Hash = Shake;
    type Seed = [u8; 24];
    type Digest = [u8; 42];
}

impl SLHDSAParams for SLHDSA_SHAKE_256sParams {
    const n: usize = 32;
    const h: usize = 64;
    const d: usize = 8;
    const h_prime: usize = 8;
    const a: usize = 14;
    const k: usize = 22;
    const lg_w: usize = 4;
    const m: usize = 47;

    const ALG_NAME: &'static str = SLH_DSA_SHAKE_256s_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_256bit;
    /// id-slh-dsa-shake-256s { sigAlgs 30 }
    const OID: &'static [u32] = &[2, 16, 840, 1, 101, 3, 4, 3, 30];
    const OID_DER: &'static [u8] = &sig_algs_oid_der(30);

    type Hash = Shake;
    type Seed = [u8; 32];
    type Digest = [u8; 47];
}

impl SLHDSAParams for SLHDSA_SHAKE_256fParams {
    const n: usize = 32;
    const h: usize = 68;
    const d: usize = 17;
    const h_prime: usize = 4;
    const a: usize = 9;
    const k: usize = 35;
    const lg_w: usize = 4;
    const m: usize = 49;

    const ALG_NAME: &'static str = SLH_DSA_SHAKE_256f_NAME;
    const MAX_SECURITY_STRENGTH: SecurityStrength = SecurityStrength::_256bit;
    /// id-slh-dsa-shake-256f { sigAlgs 31 }
    const OID: &'static [u32] = &[2, 16, 840, 1, 101, 3, 4, 3, 31];
    const OID_DER: &'static [u8] = &sig_algs_oid_der(31);

    type Hash = Shake;
    type Seed = [u8; 32];
    type Digest = [u8; 49];
}

/// A parameter set's public key length as a const generic: `P: PublicKeyLen<N>` has exactly one
/// solution per parameter set, so an impl or method generic over `N` and bound on it infers `N`
/// from `P`, and a key type that carries only `P` can still implement a `core` trait over
/// `[u8; N]`. [`PrivateKeyLen`] and [`SignatureLen`] are the same for the other two lengths.
pub trait PublicKeyLen<const N: usize>: SLHDSAParams {}
/// See [`PublicKeyLen`].
pub trait PrivateKeyLen<const N: usize>: SLHDSAParams {}
/// See [`PublicKeyLen`].
pub trait SignatureLen<const N: usize>: SLHDSAParams {}

impl PublicKeyLen<{ SLHDSA_SHA2_128sParams::PK_LEN }> for SLHDSA_SHA2_128sParams {}
impl PrivateKeyLen<{ SLHDSA_SHA2_128sParams::SK_LEN }> for SLHDSA_SHA2_128sParams {}
impl SignatureLen<{ SLHDSA_SHA2_128sParams::SIG_LEN }> for SLHDSA_SHA2_128sParams {}
impl PublicKeyLen<{ SLHDSA_SHA2_128fParams::PK_LEN }> for SLHDSA_SHA2_128fParams {}
impl PrivateKeyLen<{ SLHDSA_SHA2_128fParams::SK_LEN }> for SLHDSA_SHA2_128fParams {}
impl SignatureLen<{ SLHDSA_SHA2_128fParams::SIG_LEN }> for SLHDSA_SHA2_128fParams {}
impl PublicKeyLen<{ SLHDSA_SHA2_192sParams::PK_LEN }> for SLHDSA_SHA2_192sParams {}
impl PrivateKeyLen<{ SLHDSA_SHA2_192sParams::SK_LEN }> for SLHDSA_SHA2_192sParams {}
impl SignatureLen<{ SLHDSA_SHA2_192sParams::SIG_LEN }> for SLHDSA_SHA2_192sParams {}
impl PublicKeyLen<{ SLHDSA_SHA2_192fParams::PK_LEN }> for SLHDSA_SHA2_192fParams {}
impl PrivateKeyLen<{ SLHDSA_SHA2_192fParams::SK_LEN }> for SLHDSA_SHA2_192fParams {}
impl SignatureLen<{ SLHDSA_SHA2_192fParams::SIG_LEN }> for SLHDSA_SHA2_192fParams {}
impl PublicKeyLen<{ SLHDSA_SHA2_256sParams::PK_LEN }> for SLHDSA_SHA2_256sParams {}
impl PrivateKeyLen<{ SLHDSA_SHA2_256sParams::SK_LEN }> for SLHDSA_SHA2_256sParams {}
impl SignatureLen<{ SLHDSA_SHA2_256sParams::SIG_LEN }> for SLHDSA_SHA2_256sParams {}
impl PublicKeyLen<{ SLHDSA_SHA2_256fParams::PK_LEN }> for SLHDSA_SHA2_256fParams {}
impl PrivateKeyLen<{ SLHDSA_SHA2_256fParams::SK_LEN }> for SLHDSA_SHA2_256fParams {}
impl SignatureLen<{ SLHDSA_SHA2_256fParams::SIG_LEN }> for SLHDSA_SHA2_256fParams {}
impl PublicKeyLen<{ SLHDSA_SHAKE_128sParams::PK_LEN }> for SLHDSA_SHAKE_128sParams {}
impl PrivateKeyLen<{ SLHDSA_SHAKE_128sParams::SK_LEN }> for SLHDSA_SHAKE_128sParams {}
impl SignatureLen<{ SLHDSA_SHAKE_128sParams::SIG_LEN }> for SLHDSA_SHAKE_128sParams {}
impl PublicKeyLen<{ SLHDSA_SHAKE_128fParams::PK_LEN }> for SLHDSA_SHAKE_128fParams {}
impl PrivateKeyLen<{ SLHDSA_SHAKE_128fParams::SK_LEN }> for SLHDSA_SHAKE_128fParams {}
impl SignatureLen<{ SLHDSA_SHAKE_128fParams::SIG_LEN }> for SLHDSA_SHAKE_128fParams {}
impl PublicKeyLen<{ SLHDSA_SHAKE_192sParams::PK_LEN }> for SLHDSA_SHAKE_192sParams {}
impl PrivateKeyLen<{ SLHDSA_SHAKE_192sParams::SK_LEN }> for SLHDSA_SHAKE_192sParams {}
impl SignatureLen<{ SLHDSA_SHAKE_192sParams::SIG_LEN }> for SLHDSA_SHAKE_192sParams {}
impl PublicKeyLen<{ SLHDSA_SHAKE_192fParams::PK_LEN }> for SLHDSA_SHAKE_192fParams {}
impl PrivateKeyLen<{ SLHDSA_SHAKE_192fParams::SK_LEN }> for SLHDSA_SHAKE_192fParams {}
impl SignatureLen<{ SLHDSA_SHAKE_192fParams::SIG_LEN }> for SLHDSA_SHAKE_192fParams {}
impl PublicKeyLen<{ SLHDSA_SHAKE_256sParams::PK_LEN }> for SLHDSA_SHAKE_256sParams {}
impl PrivateKeyLen<{ SLHDSA_SHAKE_256sParams::SK_LEN }> for SLHDSA_SHAKE_256sParams {}
impl SignatureLen<{ SLHDSA_SHAKE_256sParams::SIG_LEN }> for SLHDSA_SHAKE_256sParams {}
impl PublicKeyLen<{ SLHDSA_SHAKE_256fParams::PK_LEN }> for SLHDSA_SHAKE_256fParams {}
impl PrivateKeyLen<{ SLHDSA_SHAKE_256fParams::SK_LEN }> for SLHDSA_SHAKE_256fParams {}
impl SignatureLen<{ SLHDSA_SHAKE_256fParams::SIG_LEN }> for SLHDSA_SHAKE_256fParams {}

#[cfg(test)]
mod tests {
    use super::*;

    /// One row of FIPS 205, Table 2: 𝑛, ℎ, 𝑑, ℎ′, 𝑎, 𝑘, 𝑙𝑔𝑤, 𝑚, security category, pk bytes,
    /// sig bytes. Transcribed from the published table.
    type Row = [usize; 11];

    const ROW_128s: Row = [16, 63, 7, 9, 12, 14, 4, 30, 1, 32, 7_856];
    const ROW_128f: Row = [16, 66, 22, 3, 6, 33, 4, 34, 1, 32, 17_088];
    const ROW_192s: Row = [24, 63, 7, 9, 14, 17, 4, 39, 3, 48, 16_224];
    const ROW_192f: Row = [24, 66, 22, 3, 8, 33, 4, 42, 3, 48, 35_664];
    const ROW_256s: Row = [32, 64, 8, 8, 14, 22, 4, 47, 5, 64, 29_792];
    const ROW_256f: Row = [32, 68, 17, 4, 9, 35, 4, 49, 5, 64, 49_856];

    fn check_row<P: SLHDSAParams>(row: Row, oid_last: u32) {
        let name = P::ALG_NAME;
        let assigned = [P::n, P::h, P::d, P::h_prime, P::a, P::k, P::lg_w, P::m];
        assert_eq!(assigned, row[..8], "{name}: assigned values vs Table 2");
        let strength = match row[8] {
            1 => SecurityStrength::_128bit,
            3 => SecurityStrength::_192bit,
            _ => SecurityStrength::_256bit,
        };
        assert_eq!(P::MAX_SECURITY_STRENGTH, strength, "{name}: security category");
        assert_eq!(P::PK_LEN, row[9], "{name}: pk bytes");
        assert_eq!(P::SIG_LEN, row[10], "{name}: sig bytes");
        assert_eq!(P::SK_LEN, 4 * row[0], "{name}: Figure 15");
        // The run-time twin of `check_params`' digest assertion, which mutants cannot see.
        assert_eq!(P::MD_LEN + P::IDX_TREE_LEN + P::IDX_LEAF_LEN, P::m, "{name}: digest split");

        // Section 5: "When 𝑙𝑔𝑤 = 4, 𝑤 = 16, 𝑙𝑒𝑛1 = 2𝑛, 𝑙𝑒𝑛2 = 3, and 𝑙𝑒𝑛 = 2𝑛 + 3."
        assert_eq!((P::w, P::len1, P::len2, P::len), (16, 2 * P::n, 3, 2 * P::n + 3), "{name}");
        // The signature is R, then SIG_FORS, then SIG_HT (Figure 17), 𝑑 XMSS signatures
        // (Figure 13).
        assert_eq!(P::n + P::SIG_FORS_LEN + P::d * P::SIG_XMSS_LEN, P::SIG_LEN, "{name}");

        assert_eq!(<P::Seed as AsRef<[u8]>>::as_ref(&P::Seed::ZEROED).len(), P::n, "{name}: Seed");
        assert_eq!(<P::Digest as AsRef<[u8]>>::as_ref(&P::Digest::ZEROED).len(), P::m, "{name}");

        assert_eq!(P::OID, &[2, 16, 840, 1, 101, 3, 4, 3, oid_last], "{name}: OID");
        assert_eq!(P::OID_DER[..10], [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03]);
        assert_eq!(P::OID_DER[10] as u32, oid_last, "{name}: OID_DER");
    }

    #[test]
    fn test_parameter_sets_match_table_2() {
        check_row::<SLHDSA_SHA2_128sParams>(ROW_128s, 20);
        check_row::<SLHDSA_SHA2_128fParams>(ROW_128f, 21);
        check_row::<SLHDSA_SHA2_192sParams>(ROW_192s, 22);
        check_row::<SLHDSA_SHA2_192fParams>(ROW_192f, 23);
        check_row::<SLHDSA_SHA2_256sParams>(ROW_256s, 24);
        check_row::<SLHDSA_SHA2_256fParams>(ROW_256f, 25);
        check_row::<SLHDSA_SHAKE_128sParams>(ROW_128s, 26);
        check_row::<SLHDSA_SHAKE_128fParams>(ROW_128f, 27);
        check_row::<SLHDSA_SHAKE_192sParams>(ROW_192s, 28);
        check_row::<SLHDSA_SHAKE_192fParams>(ROW_192f, 29);
        check_row::<SLHDSA_SHAKE_256sParams>(ROW_256s, 30);
        check_row::<SLHDSA_SHAKE_256fParams>(ROW_256f, 31);
    }

    #[test]
    fn test_digest_split_lengths() {
        // Algorithm 19, lines 6-8, for SLH-DSA-*-128s: ⌈14⋅12/8⌉ = 21, ⌈(63 − 9)/8⌉ = 7,
        // ⌈63/56⌉ = 2. And for 256f, where ℎ − ℎ/𝑑 = 64 fills the u64: 40, 8, 1.
        assert_eq!(SLHDSA_SHA2_128sParams::MD_LEN, 21);
        assert_eq!(SLHDSA_SHA2_128sParams::IDX_TREE_LEN, 7);
        assert_eq!(SLHDSA_SHA2_128sParams::IDX_LEAF_LEN, 2);
        assert_eq!(SLHDSA_SHAKE_256fParams::MD_LEN, 40);
        assert_eq!(SLHDSA_SHAKE_256fParams::IDX_TREE_LEN, 8);
        assert_eq!(SLHDSA_SHAKE_256fParams::IDX_LEAF_LEN, 1);
    }

    #[test]
    fn test_gen_len2() {
        // Algorithm 1 for the values Section 5 states, and for the other 𝑙𝑔𝑤 the algorithm is
        // defined over: 𝑙𝑔𝑤 = 8, 𝑛 = 32 gives 𝑙𝑒𝑛1 = 32, max checksum 32⋅255 = 8160 < 256², so 2.
        assert_eq!(gen_len2(16, 4), 3);
        assert_eq!(gen_len2(24, 4), 3);
        assert_eq!(gen_len2(32, 4), 3);
        assert_eq!(gen_len2(32, 8), 2);
        // 𝑙𝑔𝑤 = 1: 𝑙𝑒𝑛1 = 128, max checksum 128, and 2^8 = 256 > 128 ≥ 2^7, so 8.
        assert_eq!(gen_len2(16, 1), 8);
        // 𝑛 = 1, 𝑙𝑔𝑤 = 8: 𝑙𝑒𝑛1 = ⌊(8 + 7)/8⌋ = 1, max checksum 255 < 256, so 1. Line 2's "− 1" is
        // what keeps 𝑙𝑒𝑛1 from being 2 here (and 𝑙𝑒𝑛2 2); for the values above it does not matter.
        assert_eq!(gen_len2(1, 8), 1);
    }
}
