//! The 32-byte address ADRS of FIPS 205, Section 4.2, and its member functions (Section 4.3,
//! Table 1).
//!
//! ADRS holds only public values (positions in the hypertree), so it is a plain array.
//!
//! Layout, in 4-byte big-endian words (Figure 2): word 0 the layer address, words 1-3 the tree
//! address, word 4 the type, and words 5-7 whose meaning the type sets (Figures 3-9).

#![allow(non_snake_case)]

/// The type word of a WOTS+ hash address (Figure 3).
pub(in crate::slhdsa) const WOTS_HASH: u32 = 0;
/// The type word of a WOTS+ public-key compression address (Figure 4).
pub(in crate::slhdsa) const WOTS_PK: u32 = 1;
/// The type word of a hash tree address (Figure 5).
pub(in crate::slhdsa) const TREE: u32 = 2;
/// The type word of a FORS tree address (Figure 6).
pub(in crate::slhdsa) const FORS_TREE: u32 = 3;
/// The type word of a FORS tree roots compression address (Figure 7).
pub(in crate::slhdsa) const FORS_ROOTS: u32 = 4;
/// The type word of a WOTS+ key generation address (Figure 8).
pub(in crate::slhdsa) const WOTS_PRF: u32 = 5;
/// The type word of a FORS key generation address (Figure 9).
pub(in crate::slhdsa) const FORS_PRF: u32 = 6;

/// The length of the compressed address ADRS^c of Section 11.2.
pub(in crate::slhdsa) const ADRS_C_LEN: usize = 22;

/// An address, ADRS (FIPS 205, Section 4.2).
///
/// `Clone` but not `Copy`, so that each of the spec's copies (`skADRS ← ADRS`) is a visible
/// `.clone()`.
#[derive(Clone)]
#[allow(clippy::upper_case_acronyms)] // FIPS 205's spelling
pub(in crate::slhdsa) struct ADRS([u8; 32]);

impl ADRS {
    /// ADRS ← toByte(0, 32): Algorithms 18 and 19, line 1, and Algorithm 20, line 4.
    pub(in crate::slhdsa) fn new() -> Self {
        Self([0u8; 32])
    }

    /// The 32 bytes, as the SHAKE instantiation absorbs them (Section 11.1).
    pub(in crate::slhdsa) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// ADRS^c = ADRS[3] ∥ ADRS[8 ∶ 16] ∥ ADRS[19] ∥ ADRS[20 ∶ 32] (Section 11.2, Figure 18), as the
    /// SHA2 instantiations absorb it. The bytes dropped are the high bytes of the layer, tree and
    /// type fields, which are zero for every value the algorithms set (Table 3 is the same member
    /// functions over the compressed form).
    pub(in crate::slhdsa) fn compressed(&self) -> [u8; ADRS_C_LEN] {
        let mut c = [0u8; ADRS_C_LEN];
        c[0] = self.0[3];
        c[1..9].copy_from_slice(&self.0[8..16]);
        c[9] = self.0[19];
        c[10..22].copy_from_slice(&self.0[20..32]);
        c
    }

    /// Writes the 4-byte big-endian word `value` at byte offset `at`: toByte(value, 4) into
    /// ADRS[at ∶ at + 4].
    fn set_word(&mut self, at: usize, value: u32) {
        self.0[at..at + 4].copy_from_slice(&value.to_be_bytes());
    }

    /// ADRS.setLayerAddress(𝑙): ADRS ← toByte(𝑙, 4) ∥ ADRS[4 ∶ 32].
    pub(in crate::slhdsa) fn setLayerAddress(&mut self, l: u32) {
        self.set_word(0, l);
    }

    /// ADRS.setTreeAddress(𝑡): ADRS ← ADRS[0 ∶ 4] ∥ toByte(𝑡, 12) ∥ ADRS[16 ∶ 32].
    ///
    /// 𝑡 < 2^64 for every parameter set (ℎ − ℎ′ ≤ 64), so the top four bytes of toByte(𝑡, 12) are
    /// zero.
    pub(in crate::slhdsa) fn setTreeAddress(&mut self, t: u64) {
        self.0[4..8].fill(0);
        self.0[8..16].copy_from_slice(&t.to_be_bytes());
    }

    /// ADRS.setTypeAndClear(𝑌): ADRS ← ADRS[0 ∶ 16] ∥ toByte(𝑌, 4) ∥ toByte(0, 12).
    pub(in crate::slhdsa) fn setTypeAndClear(&mut self, Y: u32) {
        self.set_word(16, Y);
        self.0[20..32].fill(0);
    }

    /// ADRS.setKeyPairAddress(𝑖): ADRS ← ADRS[0 ∶ 20] ∥ toByte(𝑖, 4) ∥ ADRS[24 ∶ 32].
    pub(in crate::slhdsa) fn setKeyPairAddress(&mut self, i: u32) {
        self.set_word(20, i);
    }

    /// ADRS.setChainAddress(𝑖): ADRS ← ADRS[0 ∶ 24] ∥ toByte(𝑖, 4) ∥ ADRS[28 ∶ 32].
    pub(in crate::slhdsa) fn setChainAddress(&mut self, i: u32) {
        self.set_word(24, i);
    }

    /// ADRS.setTreeHeight(𝑖): the same word as setChainAddress (Table 1).
    pub(in crate::slhdsa) fn setTreeHeight(&mut self, i: u32) {
        self.set_word(24, i);
    }

    /// ADRS.setHashAddress(𝑖): ADRS ← ADRS[0 ∶ 28] ∥ toByte(𝑖, 4).
    pub(in crate::slhdsa) fn setHashAddress(&mut self, i: u32) {
        self.set_word(28, i);
    }

    /// ADRS.setTreeIndex(𝑖): the same word as setHashAddress (Table 1).
    pub(in crate::slhdsa) fn setTreeIndex(&mut self, i: u32) {
        self.set_word(28, i);
    }

    /// 𝑖 ← ADRS.getKeyPairAddress(): 𝑖 ← toInt(ADRS[20 ∶ 24], 4).
    pub(in crate::slhdsa) fn getKeyPairAddress(&self) -> u32 {
        u32::from_be_bytes([self.0[20], self.0[21], self.0[22], self.0[23]])
    }

    /// 𝑖 ← ADRS.getTreeIndex(): 𝑖 ← toInt(ADRS[28 ∶ 32], 4).
    pub(in crate::slhdsa) fn getTreeIndex(&self) -> u32 {
        u32::from_be_bytes([self.0[28], self.0[29], self.0[30], self.0[31]])
    }
}

#[cfg(test)]
mod tests {
    //! The setters' byte positions against Table 1, and the compressed form's against
    //! Section 11.2 and Table 3. Each field is set to a value with every byte distinct, so a
    //! setter writing one byte off, or a compression taking the wrong byte, shows.

    use super::*;

    fn adrs_with_every_field_set() -> ADRS {
        let mut adrs = ADRS::new();
        adrs.setLayerAddress(0x0102_0304);
        adrs.setTreeAddress(0x1112_1314_1516_1718);
        adrs.setTypeAndClear(0x2122_2324);
        adrs.setKeyPairAddress(0x3132_3334);
        adrs.setChainAddress(0x4142_4344);
        adrs.setHashAddress(0x5152_5354);
        adrs
    }

    #[test]
    fn test_setters_write_table_1_positions() {
        let adrs = adrs_with_every_field_set();
        #[rustfmt::skip]
        let expected: [u8; 32] = [
            0x01, 0x02, 0x03, 0x04,                         // [0:4]   layer
            0x00, 0x00, 0x00, 0x00,                         // [4:16]  toByte(t, 12)
            0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
            0x21, 0x22, 0x23, 0x24,                         // [16:20] type
            0x31, 0x32, 0x33, 0x34,                         // [20:24] key pair
            0x41, 0x42, 0x43, 0x44,                         // [24:28] chain / tree height
            0x51, 0x52, 0x53, 0x54,                         // [28:32] hash / tree index
        ];
        assert_eq!(adrs.as_bytes(), &expected);
        assert_eq!(adrs.getKeyPairAddress(), 0x3132_3334);
        assert_eq!(adrs.getTreeIndex(), 0x5152_5354);
    }

    #[test]
    fn test_tree_height_and_index_share_chain_and_hash_words() {
        let mut adrs = adrs_with_every_field_set();
        adrs.setTreeHeight(0x6162_6364);
        adrs.setTreeIndex(0x7172_7374);
        assert_eq!(adrs.as_bytes()[24..32], [0x61, 0x62, 0x63, 0x64, 0x71, 0x72, 0x73, 0x74]);
        assert_eq!(adrs.getTreeIndex(), 0x7172_7374);
    }

    #[test]
    fn test_set_type_and_clear_zeroes_the_last_12_bytes_only() {
        let mut adrs = adrs_with_every_field_set();
        adrs.setTypeAndClear(FORS_PRF);
        let b = adrs.as_bytes();
        assert_eq!(b[..16], adrs_with_every_field_set().as_bytes()[..16]);
        assert_eq!(b[16..20], [0, 0, 0, 6]);
        assert_eq!(b[20..32], [0u8; 12]);
    }

    #[test]
    fn test_set_tree_address_clears_the_top_word() {
        // toByte(𝑡, 12) writes all twelve bytes, so a previous value in ADRS[4 ∶ 8] is overwritten.
        let mut adrs = ADRS([0xFF; 32]);
        adrs.setTreeAddress(1);
        assert_eq!(adrs.as_bytes()[4..16], [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(adrs.as_bytes()[..4], [0xFF; 4]);
        assert_eq!(adrs.as_bytes()[16..], [0xFF; 16]);
    }

    #[test]
    fn test_compressed_matches_table_3_positions() {
        let c = adrs_with_every_field_set().compressed();
        #[rustfmt::skip]
        let expected: [u8; ADRS_C_LEN] = [
            0x04,                                           // [0:1]   toByte(l, 1)
            0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, // [1:9]   toByte(t, 8)
            0x24,                                           // [9:10]  toByte(Y, 1)
            0x31, 0x32, 0x33, 0x34,                         // [10:14] key pair
            0x41, 0x42, 0x43, 0x44,                         // [14:18] chain / tree height
            0x51, 0x52, 0x53, 0x54,                         // [18:22] hash / tree index
        ];
        assert_eq!(c, expected);
    }

    #[test]
    fn test_type_constants() {
        // Section 4.2, footnote 5: "The type word will have a value of 0, 1, 2, 3, 4, 5, or 6",
        // named WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS, WOTS_PRF and FORS_PRF.
        assert_eq!(
            [WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS, WOTS_PRF, FORS_PRF],
            [0, 1, 2, 3, 4, 5, 6]
        );
    }
}
