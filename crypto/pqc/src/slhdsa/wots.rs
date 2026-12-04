//! WOTS+, the one-time signature of FIPS 205, Section 5: chain, wots_pkGen, wots_sign and
//! wots_pkFromSig (Algorithms 5-8).
//!
//! Every function takes the ADRS by reference and leaves it modified, as the spec's pseudocode
//! does when it passes ADRS by reference (Section 4.2 allows either); the callers set every field
//! they rely on afterwards.

#![allow(non_snake_case)]

use crate::slhdsa::adrs::{ADRS, WOTS_PK, WOTS_PRF};
use crate::slhdsa::aux_functions::{base_2b, toByte};
use crate::slhdsa::hash_suite::{Ctx, HashSuite};
use crate::slhdsa::params::SLHDSAParams;
use bouncycastle_utils::secret::{Secret, ZeroizablePrimitive};

/// The largest 𝑙𝑒𝑛 of any parameter set, 2⋅32 + 3, which sizes the base-𝑤 message array.
const MAX_LEN: usize = 67;
/// A bound on ⌈𝑙𝑒𝑛2⋅𝑙𝑔𝑤/8⌉, the checksum's byte length, which is 2 for every set.
const MAX_CSUM_LEN: usize = 4;

/// FIPS 205, Algorithm 5 (chain(𝑋, 𝑖, 𝑠, PK.seed, ADRS)): F iterated `s` times on the 𝑛-byte `X`
/// from start index `i`, in place.
///
/// The chain values below the end are secret while signing (they forge the chain's higher
/// values), so the scratch the next value is computed into is a `Secret`.
pub(in crate::slhdsa) fn chain<P: SLHDSAParams>(
    X: &mut [u8],
    i: u32,
    s: u32,
    ctx: &Ctx<P>,
    ADRS: &mut ADRS,
) {
    // Line 1: 𝑡𝑚𝑝 ← 𝑋 is `X` itself, updated in place.
    let mut next = Secret::<P::Seed>::new();
    for j in i..i + s {
        // line 2
        ADRS.setHashAddress(j); // line 3
        P::Hash::F(ctx, ADRS, X, next.as_mut()); // line 4: 𝑡𝑚𝑝 ← F(PK.seed, ADRS, 𝑡𝑚𝑝)
        X.copy_from_slice(next.as_ref());
    }
}

/// Algorithm 7 (and 8), lines 1-7: `M` as 𝑙𝑒𝑛1 base-𝑤 digits followed by the 𝑙𝑒𝑛2 digits of its
/// checksum, written into `msg[..len]`.
fn wots_msg<P: SLHDSAParams>(M: &[u8], msg: &mut [u32; MAX_LEN]) {
    const { assert!(P::len <= MAX_LEN) };
    const { assert!((P::len2 * P::lg_w).div_ceil(8) <= MAX_CSUM_LEN) };
    let mut csum: u32 = 0; // line 1
    base_2b(M, P::lg_w as u32, &mut msg[..P::len1]); // line 2: 𝑚𝑠𝑔 ← base_2b(𝑀, 𝑙𝑔𝑤, 𝑙𝑒𝑛1)
    for digit in &msg[..P::len1] {
        // line 3
        csum += P::w as u32 - 1 - digit; // line 4: 𝑐𝑠𝑢𝑚 ← 𝑐𝑠𝑢𝑚 + 𝑤 − 1 − 𝑚𝑠𝑔[𝑖]
    }
    // Line 6: 𝑐𝑠𝑢𝑚 ← 𝑐𝑠𝑢𝑚 ≪ ((8 − ((𝑙𝑒𝑛2⋅𝑙𝑔𝑤) mod 8)) mod 8), a left shift by 4 for 𝑙𝑔𝑤 = 4.
    csum <<= (8 - ((P::len2 * P::lg_w) % 8)) % 8;
    // Line 7: 𝑚𝑠𝑔 ← 𝑚𝑠𝑔 ∥ base_2b(toByte(𝑐𝑠𝑢𝑚, ⌈𝑙𝑒𝑛2⋅𝑙𝑔𝑤/8⌉), 𝑙𝑔𝑤, 𝑙𝑒𝑛2).
    let csum_len = (P::len2 * P::lg_w).div_ceil(8);
    let mut csum_bytes = [0u8; MAX_CSUM_LEN];
    toByte(csum as u64, &mut csum_bytes[..csum_len]);
    base_2b(&csum_bytes[..csum_len], P::lg_w as u32, &mut msg[P::len1..P::len]);
}

/// The address of the WOTS+ public-key compression (Algorithm 6, lines 10-12; Algorithm 8,
/// lines 12-14) or of the secret-value PRF (Algorithm 6, lines 1-3; Algorithm 7, lines 8-10):
/// a copy of `ADRS` with type `Y` and the same key pair address.
///
/// The spec makes the compression address after the chains are computed; making it before is the
/// same address, since setTypeAndClear clears the chain and hash words the loop changes.
fn keypair_adrs_of_type(ADRS: &ADRS, Y: u32) -> ADRS {
    let mut adrs = ADRS.clone();
    adrs.setTypeAndClear(Y);
    adrs.setKeyPairAddress(ADRS.getKeyPairAddress());
    adrs
}

/// FIPS 205, Algorithm 6 (wots_pkGen(SK.seed, PK.seed, ADRS)): the WOTS+ public key of the key pair
/// `ADRS` names, written into the 𝑛-byte `pk`.
///
/// The 𝑙𝑒𝑛 public values are absorbed into T_len as each is computed rather than gathered into
/// the array 𝑡𝑚𝑝 first; T_len reads them in the same order, so the output is the same.
pub(in crate::slhdsa) fn wots_pkGen<P: SLHDSAParams>(
    SK_seed: &[u8],
    ctx: &Ctx<P>,
    ADRS: &mut ADRS,
    pk: &mut [u8],
) {
    let mut skADRS = keypair_adrs_of_type(ADRS, WOTS_PRF); // lines 1-3
    let wotspkADRS = keypair_adrs_of_type(ADRS, WOTS_PK); // lines 10-12
    let mut tl = P::Hash::T_l_begin(ctx, &wotspkADRS);
    let mut tmp = Secret::<P::Seed>::new();
    for i in 0..P::len as u32 {
        // line 4
        skADRS.setChainAddress(i); // line 5
        P::Hash::PRF(ctx, &skADRS, SK_seed, tmp.as_mut()); // line 6: 𝑠𝑘 ← PRF(PK.seed, SK.seed, skADRS)
        ADRS.setChainAddress(i); // line 7
        chain::<P>(tmp.as_mut(), 0, P::w as u32 - 1, ctx, ADRS); // line 8
        P::Hash::T_l_absorb(&mut tl, tmp.as_ref());
    }
    P::Hash::T_l_finish(tl, pk); // line 13: 𝑝𝑘 ← T_len(PK.seed, wotspkADRS, 𝑡𝑚𝑝)
}

/// FIPS 205, Algorithm 7 (wots_sign(𝑀, SK.seed, PK.seed, ADRS)): the WOTS+ signature of the 𝑛-byte
/// `M`, written into the 𝑙𝑒𝑛⋅𝑛-byte `sig`.
///
/// Each secret value is generated into its slot of `sig` and chained there in place.
pub(in crate::slhdsa) fn wots_sign<P: SLHDSAParams>(
    M: &[u8],
    SK_seed: &[u8],
    ctx: &Ctx<P>,
    ADRS: &mut ADRS,
    sig: &mut [u8],
) {
    debug_assert_eq!(sig.len(), P::len * P::n);
    let mut msg = [0u32; MAX_LEN];
    wots_msg::<P>(M, &mut msg); // lines 1-7
    let mut skADRS = keypair_adrs_of_type(ADRS, WOTS_PRF); // lines 8-10
    for (i, sig_i) in sig.chunks_exact_mut(P::n).enumerate() {
        // line 11
        skADRS.setChainAddress(i as u32); // line 12
        P::Hash::PRF(ctx, &skADRS, SK_seed, sig_i); // line 13: 𝑠𝑘 ← PRF(PK.seed, SK.seed, skADRS)
        ADRS.setChainAddress(i as u32); // line 14
        chain::<P>(sig_i, 0, msg[i], ctx, ADRS); // line 15: 𝑠𝑖𝑔[𝑖] ← chain(𝑠𝑘, 0, 𝑚𝑠𝑔[𝑖], ..)
    }
}

/// FIPS 205, Algorithm 8 (wots_pkFromSig(𝑠𝑖𝑔, 𝑀, PK.seed, ADRS)): the WOTS+ public key that the
/// 𝑙𝑒𝑛⋅𝑛-byte `sig` on the 𝑛-byte `M` implies, written into the 𝑛-byte `pk_sig`.
///
/// As in [`wots_pkGen`], the chain ends are absorbed into T_len as they are computed.
pub(in crate::slhdsa) fn wots_pkFromSig<P: SLHDSAParams>(
    sig: &[u8],
    M: &[u8],
    ctx: &Ctx<P>,
    ADRS: &mut ADRS,
    pk_sig: &mut [u8],
) {
    debug_assert_eq!(sig.len(), P::len * P::n);
    let mut msg = [0u32; MAX_LEN];
    wots_msg::<P>(M, &mut msg); // lines 1-7
    let wotspkADRS = keypair_adrs_of_type(ADRS, WOTS_PK); // lines 12-14
    let mut tl = P::Hash::T_l_begin(ctx, &wotspkADRS);
    let mut tmp = P::Seed::ZEROED;
    for (i, sig_i) in sig.chunks_exact(P::n).enumerate() {
        // line 8
        ADRS.setChainAddress(i as u32); // line 9
        // Line 10: 𝑡𝑚𝑝[𝑖] ← chain(𝑠𝑖𝑔[𝑖], 𝑚𝑠𝑔[𝑖], 𝑤 − 1 − 𝑚𝑠𝑔[𝑖], PK.seed, ADRS).
        tmp.as_mut().copy_from_slice(sig_i);
        chain::<P>(tmp.as_mut(), msg[i], P::w as u32 - 1 - msg[i], ctx, ADRS);
        P::Hash::T_l_absorb(&mut tl, tmp.as_ref());
    }
    P::Hash::T_l_finish(tl, pk_sig); // line 15: 𝑝𝑘𝑠𝑖𝑔 ← T_len(PK.seed, wotspkADRS, 𝑡𝑚𝑝)
}
