//! XMSS, FIPS 205, Section 6: xmss_node, xmss_sign and xmss_pkFromSig (Algorithms 9-11).
//!
//! XMSS nodes are public (each appears in some authentication path), so the node buffers here are
//! plain arrays; the secret values are confined to WOTS+.

#![allow(non_snake_case)]

use crate::slhdsa::adrs::{ADRS, TREE, WOTS_HASH};
use crate::slhdsa::hash_suite::{Ctx, HashSuite};
use crate::slhdsa::params::{MAX_N, SLHDSAParams};
use crate::slhdsa::wots::{wots_pkFromSig, wots_pkGen, wots_sign};

/// FIPS 205, Algorithm 9 (xmss_node(SK.seed, 𝑖, 𝑧, PK.seed, ADRS)): the root of the subtree of
/// height `z` at index `i`, written into the 𝑛-byte `node`. Requires 𝑧 ≤ ℎ′ and 𝑖 < 2^(ℎ′−𝑧).
///
/// Recursive, as the spec writes it: the depth is at most ℎ′ ≤ 9, and each level's frame holds
/// one 2𝑛-byte pair of child nodes.
pub(in crate::slhdsa) fn xmss_node<P: SLHDSAParams>(
    SK_seed: &[u8],
    i: u32,
    z: u32,
    ctx: &Ctx<P>,
    ADRS: &mut ADRS,
    node: &mut [u8],
) {
    if z == 0 {
        // line 1
        ADRS.setTypeAndClear(WOTS_HASH); // line 2
        ADRS.setKeyPairAddress(i); // line 3
        wots_pkGen::<P>(SK_seed, ctx, ADRS, node); // line 4
    } else {
        // 𝑙𝑛𝑜𝑑𝑒 ∥ 𝑟𝑛𝑜𝑑𝑒, the input to H.
        let mut children = [0u8; 2 * MAX_N];
        let (lnode, rnode) = children[..2 * P::n].split_at_mut(P::n);
        xmss_node::<P>(SK_seed, 2 * i, z - 1, ctx, ADRS, lnode); // line 6
        xmss_node::<P>(SK_seed, 2 * i + 1, z - 1, ctx, ADRS, rnode); // line 7
        ADRS.setTypeAndClear(TREE); // line 8
        ADRS.setTreeHeight(z); // line 9
        ADRS.setTreeIndex(i); // line 10
        P::Hash::H(ctx, ADRS, &children[..2 * P::n], node); // line 11
    }
}

/// FIPS 205, Algorithm 10 (xmss_sign(𝑀, SK.seed, 𝑖𝑑𝑥, PK.seed, ADRS)): the XMSS signature of the
/// 𝑛-byte `M` with WOTS+ key `idx`, written into the (𝑙𝑒𝑛 + ℎ′)⋅𝑛-byte `SIG_XMSS` as 𝑠𝑖𝑔 ∥ AUTH.
pub(in crate::slhdsa) fn xmss_sign<P: SLHDSAParams>(
    M: &[u8],
    SK_seed: &[u8],
    idx: u32,
    ctx: &Ctx<P>,
    ADRS: &mut ADRS,
    SIG_XMSS: &mut [u8],
) {
    debug_assert_eq!(SIG_XMSS.len(), P::SIG_XMSS_LEN);
    // Line 8: SIG_XMSS ← 𝑠𝑖𝑔 ∥ AUTH, written in place.
    let (sig, AUTH) = SIG_XMSS.split_at_mut(P::len * P::n);
    for (j, AUTH_j) in AUTH.chunks_exact_mut(P::n).enumerate() {
        // line 1
        let k = (idx >> j) ^ 1; // line 2: 𝑘 ← ⌊𝑖𝑑𝑥/2^𝑗⌋ ⊕ 1
        xmss_node::<P>(SK_seed, k, j as u32, ctx, ADRS, AUTH_j); // line 3
    }
    ADRS.setTypeAndClear(WOTS_HASH); // line 5
    ADRS.setKeyPairAddress(idx); // line 6
    wots_sign::<P>(M, SK_seed, ctx, ADRS, sig); // line 7
}

/// FIPS 205, Algorithm 11 (xmss_pkFromSig(𝑖𝑑𝑥, SIG_XMSS, 𝑀, PK.seed, ADRS)): the XMSS root that
/// `SIG_XMSS` on the 𝑛-byte `M` with WOTS+ key `idx` implies, written into the 𝑛-byte `root`.
pub(in crate::slhdsa) fn xmss_pkFromSig<P: SLHDSAParams>(
    idx: u32,
    SIG_XMSS: &[u8],
    M: &[u8],
    ctx: &Ctx<P>,
    ADRS: &mut ADRS,
    root: &mut [u8],
) {
    debug_assert_eq!(SIG_XMSS.len(), P::SIG_XMSS_LEN);
    let n = P::n;
    ADRS.setTypeAndClear(WOTS_HASH); // line 1
    ADRS.setKeyPairAddress(idx); // line 2
    // Lines 3-4: 𝑠𝑖𝑔 ← SIG_XMSS[0 ∶ 𝑙𝑒𝑛⋅𝑛], AUTH ← SIG_XMSS[𝑙𝑒𝑛⋅𝑛 ∶ (𝑙𝑒𝑛 + ℎ′)⋅𝑛].
    let (sig, AUTH) = SIG_XMSS.split_at(P::len * n);
    // 𝑛𝑜𝑑𝑒[0] is `root`; `pair` is the 2𝑛-byte input to H, which line 17 copies back into it.
    wots_pkFromSig::<P>(sig, M, ctx, ADRS, root); // line 5
    ADRS.setTypeAndClear(TREE); // line 6
    ADRS.setTreeIndex(idx); // line 7
    let mut pair = [0u8; 2 * MAX_N];
    for (k, AUTH_k) in AUTH.chunks_exact(n).enumerate() {
        // line 8
        ADRS.setTreeHeight(k as u32 + 1); // line 9
        if (idx >> k) & 1 == 0 {
            // line 10: ⌊𝑖𝑑𝑥/2^𝑘⌋ is even
            ADRS.setTreeIndex(ADRS.getTreeIndex() / 2); // line 11
            // Line 12: 𝑛𝑜𝑑𝑒[1] ← H(PK.seed, ADRS, 𝑛𝑜𝑑𝑒[0] ∥ AUTH[𝑘]).
            pair[..n].copy_from_slice(root);
            pair[n..2 * n].copy_from_slice(AUTH_k);
        } else {
            ADRS.setTreeIndex((ADRS.getTreeIndex() - 1) / 2); // line 14
            // Line 15: 𝑛𝑜𝑑𝑒[1] ← H(PK.seed, ADRS, AUTH[𝑘] ∥ 𝑛𝑜𝑑𝑒[0]).
            pair[..n].copy_from_slice(AUTH_k);
            pair[n..2 * n].copy_from_slice(root);
        }
        P::Hash::H(ctx, ADRS, &pair[..2 * n], root); // lines 12/15 and 17: 𝑛𝑜𝑑𝑒[0] ← 𝑛𝑜𝑑𝑒[1]
    }
}
