//! FIPS 205, Section 4.4: toInt, toByte and base_2b (Algorithms 2-4), and the split of the
//! message digest into 𝑚𝑑, 𝑖𝑑𝑥𝑡𝑟𝑒𝑒 and 𝑖𝑑𝑥𝑙𝑒𝑎𝑓 that Algorithms 19 and 20 share.
//!
//! Every value these see is public (digests, checksums of public digests, positions), so they
//! branch and index freely.

#![allow(non_snake_case)]

use crate::slhdsa::params::SLHDSAParams;

/// FIPS 205, Algorithm 2 (toInt(𝑋, 𝑛)): the big-endian integer value of `X`, 𝑛 = `X.len()`.
///
/// Only called with 𝑛 ≤ 8, the longest being 𝑖𝑑𝑥𝑡𝑟𝑒𝑒's ⌈(ℎ − ℎ/𝑑)/8⌉ (checked per parameter set
/// in `params`).
pub(in crate::slhdsa) fn toInt(X: &[u8]) -> u64 {
    debug_assert!(X.len() <= 8, "toInt: more than 64 bits");
    let mut total: u64 = 0; // line 1
    for x in X {
        // line 2
        total = (total << 8) + *x as u64; // line 3: 𝑡𝑜𝑡𝑎𝑙 ← 256⋅𝑡𝑜𝑡𝑎𝑙 + 𝑋[𝑖]
    }
    total // line 5
}

/// FIPS 205, Algorithm 3 (toByte(𝑥, 𝑛)): writes `x` big-endian into `S`, 𝑛 = `S.len()`.
///
/// Bits of `x` above 8𝑛 are dropped, as the algorithm drops them.
pub(in crate::slhdsa) fn toByte(x: u64, S: &mut [u8]) {
    let n = S.len();
    let mut total = x; // line 1
    for i in 0..n {
        // line 2
        S[n - 1 - i] = total as u8; // line 3: 𝑆[𝑛 − 1 − 𝑖] ← 𝑡𝑜𝑡𝑎𝑙 mod 256
        total >>= 8; // line 4: 𝑡𝑜𝑡𝑎𝑙 ← 𝑡𝑜𝑡𝑎𝑙 ≫ 8
    }
}

/// FIPS 205, Algorithm 4 (base_2b(𝑋, 𝑏, 𝑜𝑢𝑡_𝑙𝑒𝑛)): the first 𝑜𝑢𝑡_𝑙𝑒𝑛⋅𝑏 bits of `X` as
/// 𝑜𝑢𝑡_𝑙𝑒𝑛 = `baseb.len()` integers of `b` bits each, written into `baseb`.
///
/// `X` must be at least ⌈𝑜𝑢𝑡_𝑙𝑒𝑛⋅𝑏/8⌉ bytes long, and `b` at most 24, so that the 32-bit
/// 𝑡𝑜𝑡𝑎𝑙 the algorithm allows for (𝑏 + 7 bits) holds; this module calls it with 𝑏 = 𝑙𝑔𝑤 = 4 and
/// 𝑏 = 𝑎 ≤ 14.
pub(in crate::slhdsa) fn base_2b(X: &[u8], b: u32, baseb: &mut [u32]) {
    debug_assert!((1..=24).contains(&b));
    debug_assert!(X.len() >= (baseb.len() * b as usize).div_ceil(8));
    let mut in_ = 0; // line 1
    let mut bits = 0; // line 2
    let mut total: u32 = 0; // line 3
    let mask = (1u32 << b) - 1;
    for out in baseb.iter_mut() {
        // line 4
        while bits < b {
            // line 5
            // line 6: 𝑡𝑜𝑡𝑎𝑙 ← (𝑡𝑜𝑡𝑎𝑙 ≪ 8) + 𝑋[𝑖𝑛]. Bits above 𝑏 + 7 are never read again (line
            // 11 masks to 𝑏 bits below 𝑏𝑖𝑡𝑠 ≤ 𝑏 + 7), so the wrapping shift drops only those.
            total = (total << 8) + X[in_] as u32;
            in_ += 1; // line 7
            bits += 8; // line 8
        }
        bits -= b; // line 10
        *out = (total >> bits) & mask; // line 11: 𝑏𝑎𝑠𝑒𝑏[𝑜𝑢𝑡] ← (𝑡𝑜𝑡𝑎𝑙 ≫ 𝑏𝑖𝑡𝑠) mod 2^𝑏
    }
}

/// FIPS 205, Algorithm 19, lines 6-10, and the identical Algorithm 20, lines 9-13: splits the
/// 𝑚-byte `digest` into 𝑚𝑑, 𝑖𝑑𝑥𝑡𝑟𝑒𝑒 and 𝑖𝑑𝑥𝑙𝑒𝑎𝑓.
///
/// Returns (𝑚𝑑, 𝑖𝑑𝑥𝑡𝑟𝑒𝑒, 𝑖𝑑𝑥𝑙𝑒𝑎𝑓): 𝑚𝑑 the first ⌈𝑘⋅𝑎/8⌉ bytes, borrowed from `digest`;
/// 𝑖𝑑𝑥𝑡𝑟𝑒𝑒 < 2^(ℎ−ℎ/𝑑); 𝑖𝑑𝑥𝑙𝑒𝑎𝑓 < 2^(ℎ/𝑑).
pub(in crate::slhdsa) fn split_digest<P: SLHDSAParams>(digest: &[u8]) -> (&[u8], u64, u32) {
    debug_assert_eq!(digest.len(), P::m);
    let tree_start = P::MD_LEN;
    let leaf_start = tree_start + P::IDX_TREE_LEN;

    // Line 6: 𝑚𝑑 ← 𝑑𝑖𝑔𝑒𝑠𝑡[0 ∶ ⌈𝑘⋅𝑎/8⌉].
    let md = &digest[..tree_start];
    // Line 7: 𝑡𝑚𝑝_𝑖𝑑𝑥𝑡𝑟𝑒𝑒 ← 𝑑𝑖𝑔𝑒𝑠𝑡[⌈𝑘⋅𝑎/8⌉ ∶ ⌈𝑘⋅𝑎/8⌉ + ⌈(ℎ − ℎ/𝑑)/8⌉].
    let tmp_idx_tree = &digest[tree_start..leaf_start];
    // Line 8: 𝑡𝑚𝑝_𝑖𝑑𝑥𝑙𝑒𝑎𝑓 ← the next ⌈ℎ/(8𝑑)⌉ bytes.
    let tmp_idx_leaf = &digest[leaf_start..leaf_start + P::IDX_LEAF_LEN];

    // Line 9: 𝑖𝑑𝑥𝑡𝑟𝑒𝑒 ← toInt(𝑡𝑚𝑝_𝑖𝑑𝑥𝑡𝑟𝑒𝑒, ⌈(ℎ − ℎ/𝑑)/8⌉) mod 2^(ℎ−ℎ/𝑑). ℎ − ℎ/𝑑 is 54 to 64,
    // so the mask is written as a right shift of all-ones by 64 − (ℎ − ℎ/𝑑), which is 0 to 10 and
    // never the 64 that `(1 << 64) − 1` would need for the sets where ℎ − ℎ/𝑑 = 64.
    let idx_tree = toInt(tmp_idx_tree) & (u64::MAX >> (64 - (P::h - P::h_prime)));
    // Line 10: 𝑖𝑑𝑥𝑙𝑒𝑎𝑓 ← toInt(𝑡𝑚𝑝_𝑖𝑑𝑥𝑙𝑒𝑎𝑓, ⌈ℎ/(8𝑑)⌉) mod 2^(ℎ/𝑑).
    let idx_leaf = (toInt(tmp_idx_leaf) & ((1u64 << P::h_prime) - 1)) as u32;

    (md, idx_tree, idx_leaf)
}

#[cfg(test)]
mod tests {
    //! The expected values are worked from the algorithms' definitions by hand, bit by bit, and
    //! were cross-checked with a direct Python transliteration of Algorithms 2-4 and of
    //! Algorithm 19, lines 6-10.

    use super::*;
    use crate::slhdsa::params::{SLHDSA_SHA2_128sParams, SLHDSA_SHAKE_256fParams};

    #[test]
    fn test_to_int() {
        assert_eq!(toInt(&[]), 0);
        assert_eq!(toInt(&[0x12]), 0x12);
        assert_eq!(toInt(&[0x01, 0x02, 0x03]), 0x01_0203);
        assert_eq!(toInt(&[0xFF; 8]), u64::MAX);
        assert_eq!(toInt(&[0x80, 0, 0, 0, 0, 0, 0, 0x01]), 0x8000_0000_0000_0001);
    }

    #[test]
    fn test_to_byte() {
        let mut s = [0xAAu8; 4];
        toByte(0x0102_0304, &mut s);
        assert_eq!(s, [0x01, 0x02, 0x03, 0x04]);
        // 𝑛 shorter than 𝑥: only the low 8𝑛 bits.
        let mut s = [0xAAu8; 2];
        toByte(0x0102_0304, &mut s);
        assert_eq!(s, [0x03, 0x04]);
        // 𝑛 longer than 8 bytes: the high bytes are zero.
        let mut s = [0xAAu8; 12];
        toByte(u64::MAX, &mut s);
        assert_eq!(s, [0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
    }

    #[test]
    fn test_base_2b() {
        let x = [0x12, 0x34, 0x56];
        // 𝑏 = 4 (𝑙𝑔𝑤): one nibble each, most significant first.
        let mut out = [0u32; 6];
        base_2b(&x, 4, &mut out);
        assert_eq!(out, [1, 2, 3, 4, 5, 6]);
        // 𝑏 = 12: 0x123, 0x456.
        let mut out = [0u32; 2];
        base_2b(&x, 12, &mut out);
        assert_eq!(out, [0x123, 0x456]);
        // 𝑏 = 6: 000100 100011 010001 010110.
        let mut out = [0u32; 4];
        base_2b(&x, 6, &mut out);
        assert_eq!(out, [4, 35, 17, 22]);
        // 𝑜𝑢𝑡_𝑙𝑒𝑛⋅𝑏 short of all of 𝑋: 𝑏 = 14 over 0x123456 reads 00010010001101 only.
        let mut out = [0u32; 1];
        base_2b(&x, 14, &mut out);
        assert_eq!(out, [0x048D]);
        // 𝑏 = 9 across five bytes, FF 80 7F 00 FF: 111111111 000000001 111111000 000001111.
        let mut out = [0u32; 4];
        base_2b(&[0xFF, 0x80, 0x7F, 0x00, 0xFF], 9, &mut out);
        assert_eq!(out, [0x1FF, 0x001, 0x1F8, 0x00F]);
    }

    #[test]
    fn test_split_digest_128s() {
        // 𝑚 = 30: 𝑚𝑑 is bytes 0..21, 𝑡𝑚𝑝_𝑖𝑑𝑥𝑡𝑟𝑒𝑒 bytes 21..28, 𝑡𝑚𝑝_𝑖𝑑𝑥𝑙𝑒𝑎𝑓 bytes 28..30.
        let digest: [u8; 30] = core::array::from_fn(|i| 0xC0 | i as u8);
        let (md, idx_tree, idx_leaf) = split_digest::<SLHDSA_SHA2_128sParams>(&digest);
        assert_eq!(md, &digest[..21]);
        // toInt(D5 D6 D7 D8 D9 DA DB) mod 2^54 drops the top two bits of 0xD5.
        assert_eq!(idx_tree, 0x0015_D6D7_D8D9_DADB);
        // toInt(DC DD) mod 2^9 = 0x0DD | (0xDC & 1) << 8.
        assert_eq!(idx_leaf, 0x0DD);
    }

    #[test]
    fn test_split_digest_256f_keeps_all_64_tree_bits() {
        // 𝑚 = 49: 𝑚𝑑 is bytes 0..40, then 8 bytes of tree and 1 of leaf. ℎ − ℎ/𝑑 = 64, so no bit
        // of 𝑖𝑑𝑥𝑡𝑟𝑒𝑒 is masked, and ℎ/𝑑 = 4 keeps the low nibble of the leaf byte.
        let mut digest = [0u8; 49];
        digest[40..48].copy_from_slice(&[0xFF, 0xEE, 0xDD, 0xCC, 0xBB, 0xAA, 0x99, 0x88]);
        digest[48] = 0x7B;
        let (md, idx_tree, idx_leaf) = split_digest::<SLHDSA_SHAKE_256fParams>(&digest);
        assert_eq!(md.len(), 40);
        assert_eq!(idx_tree, 0xFFEE_DDCC_BBAA_9988);
        assert_eq!(idx_leaf, 0xB);
    }
}
