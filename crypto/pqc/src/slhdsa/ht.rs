//! The SLH-DSA hypertree, FIPS 205, Section 7: ht_sign and ht_verify (Algorithms 12 and 13).

#![allow(non_snake_case)]

use crate::slhdsa::adrs::ADRS;
use crate::slhdsa::hash_suite::Ctx;
use crate::slhdsa::params::SLHDSAParams;
use crate::slhdsa::xmss::{xmss_pkFromSig, xmss_sign};
use bouncycastle_utils::secret::ZeroizablePrimitive;

/// Lines 7-8 of Algorithm 12 and 6-7 of Algorithm 13: the leaf index in the next layer up is the
/// ℎ′ least significant bits of 𝑖𝑑𝑥𝑡𝑟𝑒𝑒, and the tree index the bits above them.
fn next_layer<P: SLHDSAParams>(idx_tree: u64) -> (u64, u32) {
    let idx_leaf = (idx_tree & ((1u64 << P::h_prime) - 1)) as u32; // 𝑖𝑑𝑥𝑡𝑟𝑒𝑒 mod 2^ℎ′
    (idx_tree >> P::h_prime, idx_leaf) // 𝑖𝑑𝑥𝑡𝑟𝑒𝑒 ≫ ℎ′
}

/// FIPS 205, Algorithm 12 (ht_sign(𝑀, SK.seed, PK.seed, 𝑖𝑑𝑥𝑡𝑟𝑒𝑒, 𝑖𝑑𝑥𝑙𝑒𝑎𝑓)): the hypertree
/// signature of the 𝑛-byte `M`, written into the (ℎ + 𝑑⋅𝑙𝑒𝑛)⋅𝑛-byte `SIG_HT` as its 𝑑 XMSS
/// signatures, bottom layer first.
pub(in crate::slhdsa) fn ht_sign<P: SLHDSAParams>(
    M: &[u8],
    SK_seed: &[u8],
    ctx: &Ctx<P>,
    idx_tree: u64,
    idx_leaf: u32,
    SIG_HT: &mut [u8],
) {
    debug_assert_eq!(SIG_HT.len(), P::d * P::SIG_XMSS_LEN);
    let mut idx_tree = idx_tree;
    let mut ADRS = ADRS::new(); // line 1
    ADRS.setTreeAddress(idx_tree); // line 2
    // Lines 4 and 12: SIG_HT ← SIG_tmp ∥ .. is each layer's slice of `SIG_HT`, written in place.
    let (SIG_tmp, upper_layers) = SIG_HT.split_at_mut(P::SIG_XMSS_LEN);
    xmss_sign::<P>(M, SK_seed, idx_leaf, ctx, &mut ADRS, SIG_tmp); // line 3
    let mut root = P::Seed::ZEROED;
    xmss_pkFromSig::<P>(idx_leaf, SIG_tmp, M, ctx, &mut ADRS, root.as_mut()); // line 5
    for (j, SIG_tmp) in (1..P::d as u32).zip(upper_layers.chunks_exact_mut(P::SIG_XMSS_LEN)) {
        // line 6
        let (next_tree, idx_leaf) = next_layer::<P>(idx_tree); // lines 7-8
        idx_tree = next_tree;
        ADRS.setLayerAddress(j); // line 9
        ADRS.setTreeAddress(idx_tree); // line 10
        xmss_sign::<P>(root.as_ref(), SK_seed, idx_leaf, ctx, &mut ADRS, SIG_tmp); // line 11
        if j < P::d as u32 - 1 {
            // Line 14: 𝑟𝑜𝑜𝑡 ← xmss_pkFromSig(𝑖𝑑𝑥𝑙𝑒𝑎𝑓, SIG_tmp, 𝑟𝑜𝑜𝑡, ..), through a copy, since the
            // message and the result are the same value.
            let message = root;
            xmss_pkFromSig::<P>(idx_leaf, SIG_tmp, message.as_ref(), ctx, &mut ADRS, root.as_mut());
        }
    }
}

/// FIPS 205, Algorithm 13 (ht_verify(𝑀, SIG_HT, PK.seed, 𝑖𝑑𝑥𝑡𝑟𝑒𝑒, 𝑖𝑑𝑥𝑙𝑒𝑎𝑓, PK.root)): whether
/// `SIG_HT` is a hypertree signature of the 𝑛-byte `M` under `PK_root`.
///
/// Every input is public, so the final comparison need not be constant-time.
pub(in crate::slhdsa) fn ht_verify<P: SLHDSAParams>(
    M: &[u8],
    SIG_HT: &[u8],
    ctx: &Ctx<P>,
    idx_tree: u64,
    idx_leaf: u32,
    PK_root: &[u8],
) -> bool {
    debug_assert_eq!(SIG_HT.len(), P::d * P::SIG_XMSS_LEN);
    let mut idx_tree = idx_tree;
    let mut ADRS = ADRS::new(); // line 1
    ADRS.setTreeAddress(idx_tree); // line 2
    let (SIG_tmp, upper_layers) = SIG_HT.split_at(P::SIG_XMSS_LEN); // line 3
    let mut node = P::Seed::ZEROED;
    xmss_pkFromSig::<P>(idx_leaf, SIG_tmp, M, ctx, &mut ADRS, node.as_mut()); // line 4
    for (j, SIG_tmp) in (1..P::d as u32).zip(upper_layers.chunks_exact(P::SIG_XMSS_LEN)) {
        // lines 5 and 10
        let (next_tree, idx_leaf) = next_layer::<P>(idx_tree); // lines 6-7
        idx_tree = next_tree;
        ADRS.setLayerAddress(j); // line 8
        ADRS.setTreeAddress(idx_tree); // line 9
        // Line 11: 𝑛𝑜𝑑𝑒 ← xmss_pkFromSig(𝑖𝑑𝑥𝑙𝑒𝑎𝑓, SIG_tmp, 𝑛𝑜𝑑𝑒, ..), through a copy, as above.
        let message = node;
        xmss_pkFromSig::<P>(idx_leaf, SIG_tmp, message.as_ref(), ctx, &mut ADRS, node.as_mut());
    }
    node.as_ref() == PK_root // lines 13-17
}
