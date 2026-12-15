//! The six functions of FIPS 205, Section 4.1 -- PRF_msg, H_msg, PRF, T_ℓ, H and F -- in the three
//! instantiations of Section 11: SHAKE (11.1), SHA2 for security category 1 (11.2.1), and SHA2
//! for categories 3 and 5 (11.2.2).
//!
//! F, H, PRF and T_ℓ all begin by absorbing PK.seed (padded to a full block for SHA2), which is
//! fixed for the whole of a key generation, signature or verification. A [`HashSuite::Ctx`] holds
//! the hash state after that prefix, built once by [`HashSuite::new_ctx`], and every call clones
//! it. For SHA2 that saves one block compression per call, which is the point of the padding.
//!
//! T_ℓ takes its ℓ⋅𝑛-byte message in pieces (`T_l_begin` / `T_l_absorb` / `T_l_finish`), so that
//! WOTS+ and FORS hash their 𝑙𝑒𝑛 or 𝑘 public values as they compute them, and PRF_msg and H_msg
//! take the message as a list of parts, so that M′ = prefix ∥ ctx ∥ M is never assembled in one
//! buffer. H_msg also takes it in pieces (`H_msg_begin` / `H_msg_absorb` / `H_msg_finish`), for a
//! verifier that has the signature before the message.
//!
//! Every output buffer is 𝑛 bytes (𝑚 for H_msg): the length of `out` is the truncation length.
//! The hash states that absorb a secret (SK.seed into PRF, SK.prf into PRF_msg, secret chain values
//! into F) keep their buffers and chaining values in `Secret`s and are wiped when dropped.

#![allow(non_snake_case)]

use crate::slhdsa::adrs::ADRS;
use crate::slhdsa::mgf1::mgf1;
use crate::slhdsa::params::{MAX_N, SLHDSAParams};
use bouncycastle_core::hazmat::finish_token;
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::symmetric_key::{FromAnyKeyMaterial, MACGenerationKey};
use bouncycastle_core::traits::{Hash, HashAlgParams, HashOneShot, MACGenerator, XOF};
use bouncycastle_digest::hmac::{HMACKey, HMACParams};
use bouncycastle_digest::sha2::{SHA256, SHA512};
use bouncycastle_digest::sha3::SHAKE256;
use bouncycastle_utils::secret::Secret;

/// The hash context of parameter set `P`: [`HashSuite::Ctx`] of its instantiation.
pub(in crate::slhdsa) type Ctx<P> = <<P as SLHDSAParams>::Hash as HashSuite>::Ctx;

mod sealed {
    /// Prevents a new instantiation from being defined outside this module.
    pub trait Sealed {}
}

/// One instantiation of the functions of FIPS 205, Section 4.1, as Section 11 defines it.
///
/// Sealed: [`Shake`], [`Sha2Cat1`] and [`Sha2Cat3_5`] are the only implementations.
pub trait HashSuite: sealed::Sealed {
    /// The hash state(s) after absorbing the PK.seed prefix of F, H, PRF and T_ℓ.
    type Ctx;
    /// A T_ℓ computation in progress.
    type Tl;
    /// An H_msg computation in progress.
    type HMsg;

    /// Absorbs the PK.seed prefix that F, H, PRF and T_ℓ share.
    fn new_ctx(PK_seed: &[u8]) -> Self::Ctx;

    /// F(PK.seed, ADRS, 𝑀1), truncated to `out.len()` = 𝑛 bytes.
    fn F(ctx: &Self::Ctx, ADRS: &ADRS, M_1: &[u8], out: &mut [u8]);
    /// H(PK.seed, ADRS, 𝑀2), truncated to `out.len()` = 𝑛 bytes.
    fn H(ctx: &Self::Ctx, ADRS: &ADRS, M_2: &[u8], out: &mut [u8]);
    /// PRF(PK.seed, SK.seed, ADRS), truncated to `out.len()` = 𝑛 bytes.
    fn PRF(ctx: &Self::Ctx, ADRS: &ADRS, SK_seed: &[u8], out: &mut [u8]);

    /// Starts T_ℓ(PK.seed, ADRS, 𝑀ℓ); the 𝑀ℓ follows through [`HashSuite::T_l_absorb`].
    fn T_l_begin(ctx: &Self::Ctx, ADRS: &ADRS) -> Self::Tl;
    /// Absorbs the next piece of 𝑀ℓ.
    fn T_l_absorb(tl: &mut Self::Tl, M: &[u8]);
    /// Ends T_ℓ, truncated to `out.len()` = 𝑛 bytes.
    fn T_l_finish(tl: Self::Tl, out: &mut [u8]);

    /// PRF_msg(SK.prf, 𝑜𝑝𝑡_𝑟𝑎𝑛𝑑, 𝑀), 𝑀 being the concatenation of `M`, truncated to
    /// `out.len()` = 𝑛 bytes.
    fn PRF_msg(SK_prf: &[u8], opt_rand: &[u8], M: &[&[u8]], out: &mut [u8]);
    /// Starts H_msg(𝑅, PK.seed, PK.root, 𝑀); 𝑀 follows through [`HashSuite::H_msg_absorb`].
    fn H_msg_begin(R: &[u8], PK_seed: &[u8], PK_root: &[u8]) -> Self::HMsg;
    /// Absorbs the next piece of 𝑀.
    fn H_msg_absorb(h_msg: &mut Self::HMsg, M: &[u8]);
    /// Ends H_msg, of `out.len()` = 𝑚 bytes. `R` and `PK_seed` are those it was begun with.
    fn H_msg_finish(h_msg: &mut Self::HMsg, R: &[u8], PK_seed: &[u8], out: &mut [u8]);

    /// H_msg(𝑅, PK.seed, PK.root, 𝑀), 𝑀 being the concatenation of `M`, of `out.len()` = 𝑚
    /// bytes.
    fn H_msg(R: &[u8], PK_seed: &[u8], PK_root: &[u8], M: &[&[u8]], out: &mut [u8]) {
        let mut h_msg = Self::H_msg_begin(R, PK_seed, PK_root);
        for part in M {
            Self::H_msg_absorb(&mut h_msg, part);
        }
        Self::H_msg_finish(&mut h_msg, R, PK_seed, out);
    }
}

/* -------------------------------------------------------------------------------------------- */
/* Section 11.1: SHAKE                                                                          */
/* -------------------------------------------------------------------------------------------- */

/// FIPS 205, Section 11.1: every function is SHAKE256 over a concatenation of its inputs, those
/// that take an ADRS taking the full 32 bytes of it.
pub struct Shake;
impl sealed::Sealed for Shake {}

impl Shake {
    /// SHAKE256(PK.seed ∥ ADRS ∥ 𝑋, 8𝑛), the form F, H, PRF (𝑋 = SK.seed) and a one-piece T_ℓ
    /// share.
    fn tweak(ctx: &SHAKE256, ADRS: &ADRS, X: &[u8], out: &mut [u8]) {
        let mut shake = ctx.clone();
        shake.do_update(ADRS.as_bytes());
        shake.do_update(X);
        shake.finish_xof_into(&finish_token(), out);
    }
}

impl HashSuite for Shake {
    type Ctx = SHAKE256;
    type Tl = SHAKE256;
    type HMsg = SHAKE256;

    fn new_ctx(PK_seed: &[u8]) -> SHAKE256 {
        let mut shake = SHAKE256::new();
        shake.do_update(PK_seed);
        shake
    }

    /// F(PK.seed, ADRS, 𝑀1) = SHAKE256(PK.seed ∥ ADRS ∥ 𝑀1, 8𝑛)
    fn F(ctx: &SHAKE256, ADRS: &ADRS, M_1: &[u8], out: &mut [u8]) {
        Self::tweak(ctx, ADRS, M_1, out);
    }

    /// H(PK.seed, ADRS, 𝑀2) = SHAKE256(PK.seed ∥ ADRS ∥ 𝑀2, 8𝑛)
    fn H(ctx: &SHAKE256, ADRS: &ADRS, M_2: &[u8], out: &mut [u8]) {
        Self::tweak(ctx, ADRS, M_2, out);
    }

    /// PRF(PK.seed, SK.seed, ADRS) = SHAKE256(PK.seed ∥ ADRS ∥ SK.seed, 8𝑛)
    fn PRF(ctx: &SHAKE256, ADRS: &ADRS, SK_seed: &[u8], out: &mut [u8]) {
        Self::tweak(ctx, ADRS, SK_seed, out);
    }

    /// T_ℓ(PK.seed, ADRS, 𝑀ℓ) = SHAKE256(PK.seed ∥ ADRS ∥ 𝑀ℓ, 8𝑛)
    fn T_l_begin(ctx: &SHAKE256, ADRS: &ADRS) -> SHAKE256 {
        let mut shake = ctx.clone();
        shake.do_update(ADRS.as_bytes());
        shake
    }

    fn T_l_absorb(tl: &mut SHAKE256, M: &[u8]) {
        tl.do_update(M);
    }

    fn T_l_finish(mut tl: SHAKE256, out: &mut [u8]) {
        tl.finish_xof_into(&finish_token(), out);
    }

    /// PRF_msg(SK.prf, 𝑜𝑝𝑡_𝑟𝑎𝑛𝑑, 𝑀) = SHAKE256(SK.prf ∥ 𝑜𝑝𝑡_𝑟𝑎𝑛𝑑 ∥ 𝑀, 8𝑛)
    fn PRF_msg(SK_prf: &[u8], opt_rand: &[u8], M: &[&[u8]], out: &mut [u8]) {
        let mut shake = SHAKE256::new();
        shake.do_update(SK_prf);
        shake.do_update(opt_rand);
        for part in M {
            shake.do_update(part);
        }
        shake.finish_xof_into(&finish_token(), out);
    }

    /// H_msg(𝑅, PK.seed, PK.root, 𝑀) = SHAKE256(𝑅 ∥ PK.seed ∥ PK.root ∥ 𝑀, 8𝑚)
    fn H_msg_begin(R: &[u8], PK_seed: &[u8], PK_root: &[u8]) -> SHAKE256 {
        let mut shake = SHAKE256::new();
        shake.do_update(R);
        shake.do_update(PK_seed);
        shake.do_update(PK_root);
        shake
    }

    fn H_msg_absorb(h_msg: &mut SHAKE256, M: &[u8]) {
        h_msg.do_update(M);
    }

    fn H_msg_finish(h_msg: &mut SHAKE256, _R: &[u8], _PK_seed: &[u8], out: &mut [u8]) {
        h_msg.finish_xof_into(&finish_token(), out);
    }
}

/* -------------------------------------------------------------------------------------------- */
/* Section 11.2: SHA2, shared by both categories                                                */
/* -------------------------------------------------------------------------------------------- */

/// The largest PK.seed ∥ toByte(0, 𝑏 − 𝑛) block: SHA-512's 128 bytes.
const MAX_SHA2_BLOCK_LEN: usize = 128;
/// The largest SHA2 output used: SHA-512's 64 bytes.
const MAX_SHA2_OUTPUT_LEN: usize = 64;

/// `D` after absorbing PK.seed ∥ toByte(0, 𝑏 − 𝑛), 𝑏 being `D`'s block length (64 for
/// SHA-256, 128 for SHA-512): the prefix of F, H, PRF and T_ℓ in Sections 11.2.1 and 11.2.2.
/// Exactly one block, so the state the calls clone has compressed it.
fn sha2_ctx<D: HashOneShot + HashAlgParams>(PK_seed: &[u8]) -> D {
    let mut block = [0u8; MAX_SHA2_BLOCK_LEN];
    block[..PK_seed.len()].copy_from_slice(PK_seed);
    let mut hash = D::default();
    hash.do_update(&block[..D::BLOCK_LEN]);
    hash
}

/// Trunc𝑛(D(PK.seed ∥ toByte(0, 𝑏 − 𝑛) ∥ ADRS^c ∥ 𝑋)) from the prefixed state `ctx`: the form of
/// F, H, PRF (𝑋 = SK.seed) and a one-piece T_ℓ in Sections 11.2.1 and 11.2.2.
fn sha2_tweak<D: Hash + Clone>(ctx: &D, ADRS: &ADRS, X: &[u8], out: &mut [u8]) {
    let mut hash = sha2_tl_begin(ctx, ADRS);
    hash.do_update(X);
    // Trunc𝑛: `do_final_out` writes the leading `out.len()` bytes of the digest.
    hash.do_final_out(out);
}

/// `ctx` cloned and ADRS^c absorbed: the start of every tweakable hash.
fn sha2_tl_begin<D: Hash + Clone>(ctx: &D, ADRS: &ADRS) -> D {
    let mut hash = ctx.clone();
    hash.do_update(&ADRS.compressed());
    hash
}

/// PRF_msg(SK.prf, 𝑜𝑝𝑡_𝑟𝑎𝑛𝑑, 𝑀) = Trunc𝑛(HMAC-D(SK.prf, 𝑜𝑝𝑡_𝑟𝑎𝑛𝑑 ∥ 𝑀)), over the library's HMAC
/// (RFC 2104, the same function as FIPS 198-1's).
fn sha2_prf_msg<D, const MAC_LEN: usize>(
    SK_prf: &[u8],
    opt_rand: &[u8],
    M: &[&[u8]],
    out: &mut [u8],
) where
    D: HMACParams<MACKey = KeyMaterial<MAC_LEN>>,
{
    // SK.prf is 𝑛 ≤ 32 bytes, so it fits a KeyMaterial<32>, whose only refusal is of a longer
    // source.
    let key_material = KeyMaterial::<MAX_N>::from_bytes_as_type(SK_prf, KeyType::MACKey)
        .expect("SK.prf is at most 32 bytes");
    // The strength check is waived because FIPS 205 sets SK.prf's length, 𝑛, which is below the
    // HMAC's claimed strength for 𝑛 = 16 under HMAC-SHA-256 and for every 𝑛 under HMAC-SHA-512.
    // The refusal left, of a key type other than MACKey or Zeroized, cannot happen: the material
    // was just made as a MACKey (or found all-zero and made Zeroized).
    let key = HMACKey::<D>::from_key_material_allow_weak(&key_material)
        .expect("a MACKey of any length is an HMAC key");
    let mut generator = key.create_generator();
    generator.do_update(opt_rand);
    for part in M {
        generator.do_update(part);
    }
    // The whole tag is keyed output, so it is held in a Secret; Trunc𝑛 keeps its first 𝑛 bytes.
    let mut tag = Secret::<[u8; MAC_LEN]>::new();
    generator.do_final_out(&mut tag);
    out.copy_from_slice(&tag[..out.len()]);
}

/// H_msg(𝑅, PK.seed, PK.root, 𝑀) = MGF1-D(𝑅 ∥ PK.seed ∥ D(𝑅 ∥ PK.seed ∥ PK.root ∥ 𝑀), 𝑚).
/// The inner hash, begun: D after 𝑅 ∥ PK.seed ∥ PK.root.
fn sha2_h_msg_begin<D: HashOneShot + HashAlgParams>(R: &[u8], PK_seed: &[u8], PK_root: &[u8]) -> D {
    let mut hash = D::default();
    hash.do_update(R);
    hash.do_update(PK_seed);
    hash.do_update(PK_root);
    hash
}

/// The inner hash ended, and MGF1 over 𝑅 ∥ PK.seed ∥ its output.
fn sha2_h_msg_finish<D: HashOneShot + HashAlgParams>(
    hash: &mut D,
    R: &[u8],
    PK_seed: &[u8],
    out: &mut [u8],
) {
    let n = R.len();
    // 𝑅 ∥ PK.seed ∥ D(..), at most 32 + 32 + 64 bytes. A digest of the message, so in a Secret
    // for the case of a confidential message (FIPS 205, Section 3.1, "Destruction of sensitive
    // data").
    let mut mgf_seed = Secret::<[u8; 2 * MAX_N + MAX_SHA2_OUTPUT_LEN]>::new();
    mgf_seed[..n].copy_from_slice(R);
    mgf_seed[n..2 * n].copy_from_slice(PK_seed);
    let seed_len = 2 * n + D::OUTPUT_LEN;
    hash.finish_into(&finish_token(), &mut mgf_seed[2 * n..seed_len]);
    mgf1::<D>(&mgf_seed[..seed_len], out);
}

/* -------------------------------------------------------------------------------------------- */
/* Section 11.2.1: SHA2 for security category 1                                                 */
/* -------------------------------------------------------------------------------------------- */

/// FIPS 205, Section 11.2.1: SHA-256 throughout, HMAC-SHA-256 and MGF1-SHA-256.
pub struct Sha2Cat1;
impl sealed::Sealed for Sha2Cat1 {}

impl HashSuite for Sha2Cat1 {
    type Ctx = SHA256;
    type Tl = SHA256;
    type HMsg = SHA256;

    fn new_ctx(PK_seed: &[u8]) -> SHA256 {
        sha2_ctx::<SHA256>(PK_seed)
    }

    /// F(PK.seed, ADRS, 𝑀1) = Trunc𝑛(SHA-256(PK.seed ∥ toByte(0, 64 − 𝑛) ∥ ADRS^c ∥ 𝑀1))
    fn F(ctx: &SHA256, ADRS: &ADRS, M_1: &[u8], out: &mut [u8]) {
        sha2_tweak(ctx, ADRS, M_1, out);
    }

    /// H(PK.seed, ADRS, 𝑀2) = Trunc𝑛(SHA-256(PK.seed ∥ toByte(0, 64 − 𝑛) ∥ ADRS^c ∥ 𝑀2))
    fn H(ctx: &SHA256, ADRS: &ADRS, M_2: &[u8], out: &mut [u8]) {
        sha2_tweak(ctx, ADRS, M_2, out);
    }

    /// PRF(PK.seed, SK.seed, ADRS) = Trunc𝑛(SHA-256(PK.seed ∥ toByte(0, 64 − 𝑛) ∥ ADRS^c ∥ SK.seed))
    fn PRF(ctx: &SHA256, ADRS: &ADRS, SK_seed: &[u8], out: &mut [u8]) {
        sha2_tweak(ctx, ADRS, SK_seed, out);
    }

    /// T_ℓ(PK.seed, ADRS, 𝑀ℓ) = Trunc𝑛(SHA-256(PK.seed ∥ toByte(0, 64 − 𝑛) ∥ ADRS^c ∥ 𝑀ℓ))
    fn T_l_begin(ctx: &SHA256, ADRS: &ADRS) -> SHA256 {
        sha2_tl_begin(ctx, ADRS)
    }

    fn T_l_absorb(tl: &mut SHA256, M: &[u8]) {
        tl.do_update(M);
    }

    fn T_l_finish(tl: SHA256, out: &mut [u8]) {
        tl.do_final_out(out);
    }

    /// PRF_msg(SK.prf, 𝑜𝑝𝑡_𝑟𝑎𝑛𝑑, 𝑀) = Trunc𝑛(HMAC-SHA-256(SK.prf, 𝑜𝑝𝑡_𝑟𝑎𝑛𝑑 ∥ 𝑀))
    fn PRF_msg(SK_prf: &[u8], opt_rand: &[u8], M: &[&[u8]], out: &mut [u8]) {
        sha2_prf_msg::<SHA256, 32>(SK_prf, opt_rand, M, out);
    }

    /// H_msg(𝑅, PK.seed, PK.root, 𝑀) =
    /// MGF1-SHA-256(𝑅 ∥ PK.seed ∥ SHA-256(𝑅 ∥ PK.seed ∥ PK.root ∥ 𝑀), 𝑚)
    fn H_msg_begin(R: &[u8], PK_seed: &[u8], PK_root: &[u8]) -> SHA256 {
        sha2_h_msg_begin(R, PK_seed, PK_root)
    }

    fn H_msg_absorb(h_msg: &mut SHA256, M: &[u8]) {
        h_msg.do_update(M);
    }

    fn H_msg_finish(h_msg: &mut SHA256, R: &[u8], PK_seed: &[u8], out: &mut [u8]) {
        sha2_h_msg_finish(h_msg, R, PK_seed, out);
    }
}

/* -------------------------------------------------------------------------------------------- */
/* Section 11.2.2: SHA2 for security categories 3 and 5                                         */
/* -------------------------------------------------------------------------------------------- */

/// FIPS 205, Section 11.2.2: SHA-256 for F and PRF; SHA-512 for H and T_ℓ, HMAC-SHA-512 and
/// MGF1-SHA-512.
pub struct Sha2Cat3_5;
impl sealed::Sealed for Sha2Cat3_5 {}

/// The two prefixed states of Section 11.2.2.
pub struct Sha2Cat3_5Ctx {
    /// SHA-256 after PK.seed ∥ toByte(0, 64 − 𝑛), for F and PRF.
    sha256: SHA256,
    /// SHA-512 after PK.seed ∥ toByte(0, 128 − 𝑛), for H and T_ℓ.
    sha512: SHA512,
}

impl HashSuite for Sha2Cat3_5 {
    type Ctx = Sha2Cat3_5Ctx;
    type Tl = SHA512;
    type HMsg = SHA512;

    fn new_ctx(PK_seed: &[u8]) -> Sha2Cat3_5Ctx {
        Sha2Cat3_5Ctx { sha256: sha2_ctx::<SHA256>(PK_seed), sha512: sha2_ctx::<SHA512>(PK_seed) }
    }

    /// F(PK.seed, ADRS, 𝑀1) = Trunc𝑛(SHA-256(PK.seed ∥ toByte(0, 64 − 𝑛) ∥ ADRS^c ∥ 𝑀1))
    fn F(ctx: &Sha2Cat3_5Ctx, ADRS: &ADRS, M_1: &[u8], out: &mut [u8]) {
        sha2_tweak(&ctx.sha256, ADRS, M_1, out);
    }

    /// H(PK.seed, ADRS, 𝑀2) = Trunc𝑛(SHA-512(PK.seed ∥ toByte(0, 128 − 𝑛) ∥ ADRS^c ∥ 𝑀2))
    fn H(ctx: &Sha2Cat3_5Ctx, ADRS: &ADRS, M_2: &[u8], out: &mut [u8]) {
        sha2_tweak(&ctx.sha512, ADRS, M_2, out);
    }

    /// PRF(PK.seed, SK.seed, ADRS) = Trunc𝑛(SHA-256(PK.seed ∥ toByte(0, 64 − 𝑛) ∥ ADRS^c ∥ SK.seed))
    fn PRF(ctx: &Sha2Cat3_5Ctx, ADRS: &ADRS, SK_seed: &[u8], out: &mut [u8]) {
        sha2_tweak(&ctx.sha256, ADRS, SK_seed, out);
    }

    /// T_ℓ(PK.seed, ADRS, 𝑀ℓ) = Trunc𝑛(SHA-512(PK.seed ∥ toByte(0, 128 − 𝑛) ∥ ADRS^c ∥ 𝑀ℓ))
    fn T_l_begin(ctx: &Sha2Cat3_5Ctx, ADRS: &ADRS) -> SHA512 {
        sha2_tl_begin(&ctx.sha512, ADRS)
    }

    fn T_l_absorb(tl: &mut SHA512, M: &[u8]) {
        tl.do_update(M);
    }

    fn T_l_finish(tl: SHA512, out: &mut [u8]) {
        tl.do_final_out(out);
    }

    /// PRF_msg(SK.prf, 𝑜𝑝𝑡_𝑟𝑎𝑛𝑑, 𝑀) = Trunc𝑛(HMAC-SHA-512(SK.prf, 𝑜𝑝𝑡_𝑟𝑎𝑛𝑑 ∥ 𝑀))
    fn PRF_msg(SK_prf: &[u8], opt_rand: &[u8], M: &[&[u8]], out: &mut [u8]) {
        sha2_prf_msg::<SHA512, 64>(SK_prf, opt_rand, M, out);
    }

    /// H_msg(𝑅, PK.seed, PK.root, 𝑀) =
    /// MGF1-SHA-512(𝑅 ∥ PK.seed ∥ SHA-512(𝑅 ∥ PK.seed ∥ PK.root ∥ 𝑀), 𝑚)
    fn H_msg_begin(R: &[u8], PK_seed: &[u8], PK_root: &[u8]) -> SHA512 {
        sha2_h_msg_begin(R, PK_seed, PK_root)
    }

    fn H_msg_absorb(h_msg: &mut SHA512, M: &[u8]) {
        h_msg.do_update(M);
    }

    fn H_msg_finish(h_msg: &mut SHA512, R: &[u8], PK_seed: &[u8], out: &mut [u8]) {
        sha2_h_msg_finish(h_msg, R, PK_seed, out);
    }
}

#[cfg(test)]
mod tests {
    //! Pins each function of each instantiation to its Section 11 definition: which hash, which
    //! padding, which form of ADRS, which order of inputs. The expected values were computed with a
    //! direct Python transliteration of the Section 11.1, 11.2.1 and 11.2.2 formulas over
    //! `hashlib` (`shake_256`, `sha256`, `sha512`) and `hmac`, from the inputs below. A suite that
    //! used SHA-256 where 11.2.2 says SHA-512, the full ADRS where 11.2 says ADRS^c, or the wrong
    //! pad length, fails here before any ACVP vector is run.

    use super::*;
    use crate::slhdsa::adrs::WOTS_HASH;

    fn pk_seed<const N: usize>() -> [u8; N] {
        core::array::from_fn(|i| i as u8)
    }

    fn sk_seed<const N: usize>() -> [u8; N] {
        core::array::from_fn(|i| 0x40 + i as u8)
    }

    fn pk_root<const N: usize>() -> [u8; N] {
        core::array::from_fn(|i| 0x80 + i as u8)
    }

    /// layer 3, tree 0x0102030405060708, type WOTS_HASH, key pair 9, chain 10, hash 11.
    fn adrs() -> ADRS {
        let mut adrs = ADRS::new();
        adrs.setLayerAddress(3);
        adrs.setTreeAddress(0x0102_0304_0506_0708);
        adrs.setTypeAndClear(WOTS_HASH);
        adrs.setKeyPairAddress(9);
        adrs.setChainAddress(10);
        adrs.setHashAddress(11);
        adrs
    }

    /// Runs every function of `S` at 𝑛 = `N`, 𝑚 = `M`, and compares with `expected`.
    fn check_suite<S: HashSuite, const N: usize, const M: usize>(expected: &Expected<N, M>) {
        let ctx = S::new_ctx(&pk_seed::<N>());
        let adrs = adrs();
        let m1: [u8; N] = core::array::from_fn(|i| 0xC0 + i as u8);
        let m2: [u8; 64] = core::array::from_fn(|i| 0xA0u8.wrapping_add(i as u8));

        let mut out = [0u8; N];
        S::F(&ctx, &adrs, &m1, &mut out);
        assert_eq!(out, expected.F, "F");
        S::H(&ctx, &adrs, &m2[..2 * N], &mut out);
        assert_eq!(out, expected.H, "H");
        S::PRF(&ctx, &adrs, &sk_seed::<N>(), &mut out);
        assert_eq!(out, expected.PRF, "PRF");

        // T_ℓ over the 3𝑛 bytes 𝑀2 ∥ 𝑀1, absorbed in pieces of 𝑛, 0, 𝑛 and 𝑛.
        let mut tl = S::T_l_begin(&ctx, &adrs);
        S::T_l_absorb(&mut tl, &m2[..N]);
        S::T_l_absorb(&mut tl, &[]);
        S::T_l_absorb(&mut tl, &m2[N..2 * N]);
        S::T_l_absorb(&mut tl, &m1);
        S::T_l_finish(tl, &mut out);
        assert_eq!(out, expected.T_l, "T_l");

        // 𝑀 = "message" split as "mes" ∥ "" ∥ "sage".
        let msg: [&[u8]; 3] = [b"mes", b"", b"sage"];
        let opt_rand: [u8; N] = core::array::from_fn(|i| 0xE0u8.wrapping_add(i as u8));
        S::PRF_msg(&sk_seed::<N>(), &opt_rand, &msg, &mut out);
        assert_eq!(out, expected.PRF_msg, "PRF_msg");

        let mut digest = [0u8; M];
        S::H_msg(&expected.PRF_msg, &pk_seed::<N>(), &pk_root::<N>(), &msg, &mut digest);
        assert_eq!(digest, expected.H_msg, "H_msg");
    }

    struct Expected<const N: usize, const M: usize> {
        F: [u8; N],
        H: [u8; N],
        PRF: [u8; N],
        T_l: [u8; N],
        PRF_msg: [u8; N],
        H_msg: [u8; M],
    }

    #[test]
    fn test_shake_matches_section_11_1() {
        check_suite::<Shake, 32, 49>(&SHAKE_N32);
    }

    #[test]
    fn test_sha2_cat1_matches_section_11_2_1() {
        check_suite::<Sha2Cat1, 16, 30>(&SHA2_CAT1_N16);
    }

    #[test]
    fn test_sha2_cat3_5_matches_section_11_2_2() {
        check_suite::<Sha2Cat3_5, 24, 39>(&SHA2_CAT3_5_N24);
    }

    const SHAKE_N32: Expected<32, 49> = Expected {
        F: [
            0x5d, 0xb0, 0x27, 0x16, 0x16, 0xed, 0x2e, 0x0d, 0x05, 0x67, 0x68, 0x5b, 0xf0, 0xa6,
            0x2f, 0x33, 0x90, 0xa7, 0x7a, 0xbd, 0x4f, 0x65, 0xc7, 0x1c, 0x12, 0x6b, 0x76, 0xdb,
            0x8a, 0xca, 0x10, 0xf5,
        ],
        H: [
            0x88, 0x8e, 0xb0, 0x61, 0xd1, 0x05, 0x5a, 0x57, 0xcf, 0x3f, 0x1b, 0xa4, 0x70, 0x14,
            0xe1, 0xde, 0x2b, 0x19, 0x41, 0xd7, 0x76, 0xb3, 0xa8, 0xa0, 0xd7, 0x23, 0x61, 0x53,
            0x4b, 0x28, 0x11, 0x72,
        ],
        PRF: [
            0xed, 0x8b, 0x61, 0x71, 0xc8, 0x8d, 0x52, 0x26, 0xf3, 0x13, 0xba, 0x36, 0xe0, 0x30,
            0xa7, 0x57, 0x26, 0xaa, 0xd4, 0xb1, 0x7b, 0x03, 0x64, 0x44, 0xb3, 0x0e, 0x46, 0xaa,
            0xe6, 0x5a, 0xf7, 0x9f,
        ],
        T_l: [
            0xbc, 0xbf, 0xbb, 0xef, 0xa5, 0xca, 0xbe, 0x86, 0x82, 0xc1, 0xc0, 0xcf, 0xac, 0xc6,
            0xe1, 0xd6, 0x97, 0x9b, 0x8c, 0x41, 0x10, 0xe2, 0xa2, 0x49, 0x57, 0x95, 0x94, 0x6e,
            0x34, 0x3a, 0xfd, 0x6f,
        ],
        PRF_msg: [
            0x7c, 0x9c, 0xcd, 0x00, 0x84, 0xb7, 0x30, 0xbe, 0x1d, 0x85, 0x38, 0x03, 0x8d, 0x70,
            0x24, 0xda, 0x22, 0x3f, 0xd6, 0x50, 0x3b, 0x82, 0x51, 0x16, 0x7b, 0x38, 0x78, 0x36,
            0x40, 0x3e, 0xf7, 0x2f,
        ],
        H_msg: [
            0x65, 0x48, 0xa3, 0x6c, 0x61, 0xd3, 0xe0, 0x98, 0x68, 0x45, 0x95, 0x42, 0x51, 0x32,
            0x2b, 0x08, 0xf9, 0xeb, 0x23, 0x7d, 0xd0, 0x86, 0xce, 0x8c, 0xea, 0x00, 0x93, 0x8e,
            0xe1, 0x8e, 0x1f, 0x5c, 0xd4, 0x51, 0xed, 0x9e, 0x11, 0xa2, 0x6e, 0xa0, 0xeb, 0x9d,
            0xf8, 0x18, 0x98, 0xcd, 0x18, 0xf4, 0xd7,
        ],
    };
    const SHA2_CAT1_N16: Expected<16, 30> = Expected {
        F: [
            0x5d, 0x66, 0xe3, 0xe1, 0x6b, 0x1a, 0x6f, 0xb5, 0xca, 0xdf, 0x8e, 0x19, 0x96, 0xc4,
            0x4a, 0xc9,
        ],
        H: [
            0x7e, 0xa7, 0x69, 0x50, 0x17, 0x63, 0x91, 0x37, 0xd9, 0x44, 0x0b, 0xd2, 0x5c, 0xb2,
            0x38, 0xe4,
        ],
        PRF: [
            0x41, 0x60, 0x50, 0x78, 0x92, 0xb8, 0xcc, 0xcb, 0x46, 0x7c, 0x3a, 0x73, 0x80, 0x4d,
            0x69, 0x14,
        ],
        T_l: [
            0x3c, 0xae, 0xba, 0x01, 0xfe, 0xaf, 0x23, 0x29, 0xd0, 0xde, 0x4a, 0x85, 0x79, 0x34,
            0xeb, 0x8e,
        ],
        PRF_msg: [
            0x71, 0x35, 0xdc, 0xec, 0xaf, 0xe3, 0x44, 0xe6, 0xde, 0x0e, 0xe2, 0x11, 0x9e, 0x33,
            0xed, 0x3b,
        ],
        H_msg: [
            0x27, 0x67, 0x13, 0x7a, 0x2f, 0x70, 0x7c, 0x99, 0x3f, 0x63, 0xd3, 0x8a, 0x75, 0x1a,
            0x55, 0x2c, 0xe2, 0x57, 0xb1, 0x3b, 0x6b, 0xd0, 0xc9, 0xc9, 0xd2, 0xdc, 0x6c, 0x4c,
            0x2a, 0xed,
        ],
    };
    const SHA2_CAT3_5_N24: Expected<24, 39> = Expected {
        F: [
            0xd7, 0x48, 0xfa, 0x35, 0x81, 0x4c, 0x4e, 0xf1, 0x1c, 0x4f, 0x4e, 0x30, 0x0a, 0xc4,
            0x31, 0x15, 0xdf, 0x76, 0xae, 0x60, 0x27, 0x55, 0xd4, 0x8b,
        ],
        H: [
            0xd8, 0xc3, 0x29, 0x6d, 0x59, 0x64, 0x65, 0x10, 0xaf, 0x20, 0x09, 0xa1, 0x01, 0x1a,
            0x29, 0xa0, 0x26, 0x8a, 0xf3, 0x12, 0xd7, 0x4a, 0x75, 0xbe,
        ],
        PRF: [
            0xfd, 0xa6, 0x1f, 0x2c, 0xef, 0xa3, 0xe2, 0xf5, 0x3c, 0x4d, 0xa6, 0xe6, 0x0b, 0x62,
            0xd3, 0x2a, 0x5c, 0xe8, 0x2c, 0xd9, 0xd2, 0xaa, 0xe8, 0xea,
        ],
        T_l: [
            0xae, 0x29, 0xf6, 0xd6, 0x85, 0xe2, 0x80, 0xae, 0xf0, 0xf6, 0x2f, 0x7d, 0xad, 0x45,
            0xcb, 0x3a, 0x9a, 0x25, 0xad, 0x5c, 0x3a, 0x2d, 0xe4, 0xc5,
        ],
        PRF_msg: [
            0x32, 0xac, 0x68, 0x4a, 0x23, 0xb2, 0xb1, 0xa4, 0xab, 0x04, 0xc2, 0x92, 0x55, 0xd9,
            0x6c, 0x71, 0xc8, 0x86, 0xf1, 0x5f, 0xbf, 0xca, 0x8c, 0x8e,
        ],
        H_msg: [
            0x54, 0x5b, 0xfe, 0x1a, 0xbe, 0x3d, 0x69, 0x75, 0x4d, 0xec, 0xa3, 0xde, 0x0f, 0xdc,
            0x94, 0x0a, 0x84, 0x14, 0xf9, 0xf9, 0xbb, 0x15, 0x82, 0xf6, 0xb8, 0xf0, 0x1b, 0x1d,
            0x4d, 0xd3, 0x80, 0x69, 0xcc, 0x3c, 0x70, 0xd6, 0x2a, 0xdf, 0xe5,
        ],
    };
}
