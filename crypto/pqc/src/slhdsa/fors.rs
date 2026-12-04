//! FORS, the few-time signature of FIPS 205, Section 8: fors_skGen, fors_node, fors_sign and
//! fors_pkFromSig (Algorithms 14-17).

#![allow(non_snake_case)]

use crate::slhdsa::adrs::{ADRS, FORS_PRF, FORS_ROOTS};
use crate::slhdsa::aux_functions::base_2b;
use crate::slhdsa::hash_suite::{Ctx, HashSuite};
use crate::slhdsa::params::{MAX_N, SLHDSAParams};
use bouncycastle_utils::secret::{Secret, ZeroizablePrimitive};

/// The largest 𝑘 of any parameter set, which sizes the array of FORS indices.
const MAX_K: usize = 35;

/// FIPS 205, Algorithm 14 (fors_skGen(SK.seed, PK.seed, ADRS, 𝑖𝑑𝑥)): the FORS secret value `idx`,
/// written into the 𝑛-byte `sk`. `ADRS` is not changed.
pub(in crate::slhdsa) fn fors_skGen<P: SLHDSAParams>(
    SK_seed: &[u8],
    ctx: &Ctx<P>,
    ADRS: &ADRS,
    idx: u32,
    sk: &mut [u8],
) {
    let mut skADRS = ADRS.clone(); // line 1
    skADRS.setTypeAndClear(FORS_PRF); // line 2
    skADRS.setKeyPairAddress(ADRS.getKeyPairAddress()); // line 3
    skADRS.setTreeIndex(idx); // line 4
    P::Hash::PRF(ctx, &skADRS, SK_seed, sk); // line 5
}

/// FIPS 205, Algorithm 15 (fors_node(SK.seed, 𝑖, 𝑧, PK.seed, ADRS)): the root of the FORS subtree
/// of height `z` at index `i`, written into the 𝑛-byte `node`. Requires 𝑧 ≤ 𝑎 and
/// 𝑖 < 𝑘⋅2^(𝑎−𝑧).
///
/// Recursive, as the spec writes it: the depth is at most 𝑎 ≤ 14, and each level's frame holds one
/// 2𝑛-byte pair of child nodes. The leaves' secret values live only in a `Secret` at depth 𝑎.
pub(in crate::slhdsa) fn fors_node<P: SLHDSAParams>(
    SK_seed: &[u8],
    i: u32,
    z: u32,
    ctx: &Ctx<P>,
    ADRS: &mut ADRS,
    node: &mut [u8],
) {
    if z == 0 {
        // line 1
        let mut sk = Secret::<P::Seed>::new();
        fors_skGen::<P>(SK_seed, ctx, ADRS, i, sk.as_mut()); // line 2
        ADRS.setTreeHeight(0); // line 3
        ADRS.setTreeIndex(i); // line 4
        P::Hash::F(ctx, ADRS, sk.as_ref(), node); // line 5
    } else {
        // 𝑙𝑛𝑜𝑑𝑒 ∥ 𝑟𝑛𝑜𝑑𝑒, the input to H.
        let mut children = [0u8; 2 * MAX_N];
        let (lnode, rnode) = children[..2 * P::n].split_at_mut(P::n);
        fors_node::<P>(SK_seed, 2 * i, z - 1, ctx, ADRS, lnode); // line 7
        fors_node::<P>(SK_seed, 2 * i + 1, z - 1, ctx, ADRS, rnode); // line 8
        ADRS.setTreeHeight(z); // line 9
        ADRS.setTreeIndex(i); // line 10
        P::Hash::H(ctx, ADRS, &children[..2 * P::n], node); // line 11
    }
}

/// Algorithm 16, line 2, and Algorithm 17, line 1: 𝑖𝑛𝑑𝑖𝑐𝑒𝑠 ← base_2b(𝑚𝑑, 𝑎, 𝑘), into
/// `indices[..k]`.
fn fors_indices<P: SLHDSAParams>(md: &[u8], indices: &mut [u32; MAX_K]) {
    const { assert!(P::k <= MAX_K) };
    base_2b(md, P::a as u32, &mut indices[..P::k]);
}

/// FIPS 205, Algorithm 16 (fors_sign(𝑚𝑑, SK.seed, PK.seed, ADRS)): the FORS signature of the
/// ⌈𝑘⋅𝑎/8⌉-byte `md`, written into the 𝑘⋅(1 + 𝑎)⋅𝑛-byte `SIG_FORS` as 𝑘 groups of a secret
/// value and its 𝑎 authentication nodes.
pub(in crate::slhdsa) fn fors_sign<P: SLHDSAParams>(
    md: &[u8],
    SK_seed: &[u8],
    ctx: &Ctx<P>,
    ADRS: &mut ADRS,
    SIG_FORS: &mut [u8],
) {
    debug_assert_eq!(SIG_FORS.len(), P::SIG_FORS_LEN);
    let n = P::n;
    let a = P::a as u32;
    // Line 1: SIG_FORS starts empty; lines 4 and 9 append to it, here by writing in place.
    let mut indices = [0u32; MAX_K];
    fors_indices::<P>(md, &mut indices); // line 2
    for (i, group) in SIG_FORS.chunks_exact_mut((1 + P::a) * n).enumerate() {
        // line 3
        let i = i as u32;
        let (sk, AUTH) = group.split_at_mut(n);
        // Line 4: SIG_FORS ← SIG_FORS ∥ fors_skGen(SK.seed, PK.seed, ADRS, 𝑖⋅2^𝑎 + 𝑖𝑛𝑑𝑖𝑐𝑒𝑠[𝑖]).
        fors_skGen::<P>(SK_seed, ctx, ADRS, (i << a) + indices[i as usize], sk);
        for (j, AUTH_j) in AUTH.chunks_exact_mut(n).enumerate() {
            // line 5
            let j = j as u32;
            let s = (indices[i as usize] >> j) ^ 1; // line 6: 𝑠 ← ⌊𝑖𝑛𝑑𝑖𝑐𝑒𝑠[𝑖]/2^𝑗⌋ ⊕ 1
            // Line 7: AUTH[𝑗] ← fors_node(SK.seed, 𝑖⋅2^(𝑎−𝑗) + 𝑠, 𝑗, PK.seed, ADRS).
            fors_node::<P>(SK_seed, (i << (a - j)) + s, j, ctx, ADRS, AUTH_j);
        }
    }
}

/// FIPS 205, Algorithm 17 (fors_pkFromSig(SIG_FORS, 𝑚𝑑, PK.seed, ADRS)): the FORS public key that
/// `SIG_FORS` on `md` implies, written into the 𝑛-byte `pk`.
///
/// The 𝑘 roots are absorbed into T_𝑘 as each is computed, rather than gathered into the array
/// 𝑟𝑜𝑜𝑡 first; T_𝑘 reads them in the same order. The spec makes forspkADRS after the loop; making it
/// before is the same address, since setTypeAndClear clears the height and index words the loop
/// changes.
pub(in crate::slhdsa) fn fors_pkFromSig<P: SLHDSAParams>(
    SIG_FORS: &[u8],
    md: &[u8],
    ctx: &Ctx<P>,
    ADRS: &mut ADRS,
    pk: &mut [u8],
) {
    debug_assert_eq!(SIG_FORS.len(), P::SIG_FORS_LEN);
    let n = P::n;
    let a = P::a as u32;
    let mut indices = [0u32; MAX_K];
    fors_indices::<P>(md, &mut indices); // line 1
    let mut forspkADRS = ADRS.clone(); // line 21
    forspkADRS.setTypeAndClear(FORS_ROOTS); // line 22
    forspkADRS.setKeyPairAddress(ADRS.getKeyPairAddress()); // line 23
    let mut tl = P::Hash::T_l_begin(ctx, &forspkADRS);
    // 𝑛𝑜𝑑𝑒[0], and the 2𝑛-byte input to H that line 17 copies back into it.
    let mut node = P::Seed::ZEROED;
    let mut pair = [0u8; 2 * MAX_N];
    for (i, group) in SIG_FORS.chunks_exact((1 + P::a) * n).enumerate() {
        // line 2
        // Lines 3 and 7: 𝑠𝑘 ← SIG_FORS.getSK(𝑖), 𝑎𝑢𝑡ℎ ← SIG_FORS.getAUTH(𝑖).
        let (sk, auth) = group.split_at(n);
        let index = indices[i];
        ADRS.setTreeHeight(0); // line 4
        ADRS.setTreeIndex(((i as u32) << a) + index); // line 5: 𝑖⋅2^𝑎 + 𝑖𝑛𝑑𝑖𝑐𝑒𝑠[𝑖]
        P::Hash::F(ctx, ADRS, sk, node.as_mut()); // line 6
        for (j, auth_j) in auth.chunks_exact(n).enumerate() {
            // line 8
            ADRS.setTreeHeight(j as u32 + 1); // line 9
            if (index >> j) & 1 == 0 {
                // line 10: ⌊𝑖𝑛𝑑𝑖𝑐𝑒𝑠[𝑖]/2^𝑗⌋ is even
                ADRS.setTreeIndex(ADRS.getTreeIndex() / 2); // line 11
                // Line 12: 𝑛𝑜𝑑𝑒[1] ← H(PK.seed, ADRS, 𝑛𝑜𝑑𝑒[0] ∥ 𝑎𝑢𝑡ℎ[𝑗]).
                pair[..n].copy_from_slice(node.as_ref());
                pair[n..2 * n].copy_from_slice(auth_j);
            } else {
                ADRS.setTreeIndex((ADRS.getTreeIndex() - 1) / 2); // line 14
                // Line 15: 𝑛𝑜𝑑𝑒[1] ← H(PK.seed, ADRS, 𝑎𝑢𝑡ℎ[𝑗] ∥ 𝑛𝑜𝑑𝑒[0]).
                pair[..n].copy_from_slice(auth_j);
                pair[n..2 * n].copy_from_slice(node.as_ref());
            }
            P::Hash::H(ctx, ADRS, &pair[..2 * n], node.as_mut()); // lines 12/15 and 17
        }
        P::Hash::T_l_absorb(&mut tl, node.as_ref()); // line 19: 𝑟𝑜𝑜𝑡[𝑖] ← 𝑛𝑜𝑑𝑒[0]
    }
    P::Hash::T_l_finish(tl, pk); // line 24: 𝑝𝑘 ← T_𝑘(PK.seed, forspkADRS, 𝑟𝑜𝑜𝑡)
}
