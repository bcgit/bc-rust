//! MGF1 (RFC 8017, Appendix B.2.1), which the SHA2 instantiations of H_msg use (FIPS 205,
//! Section 11.2: "MGF1 from Appendix B.2.1 of RFC 8017 [...], where Hash is SHA-256 or SHA-512,
//! respectively").

#![allow(non_snake_case)]

use bouncycastle_core::traits::{HashAlgParams, HashOneShot};

/// MGF1(𝑚𝑔𝑓𝑆𝑒𝑒𝑑, 𝑚𝑎𝑠𝑘𝐿𝑒𝑛) over `H`, writing the 𝑚𝑎𝑠𝑘𝐿𝑒𝑛 = `mask.len()` octets into `mask`.
///
/// H_msg's mask is 𝑚 ≤ 49 bytes, far below step 1's "mask too long" bound of 2^32⋅hLen, so that
/// step is a debug assertion. The output is public (it is the message digest), so nothing here is
/// wiped.
pub(in crate::slhdsa) fn mgf1<H: HashOneShot + HashAlgParams>(mgfSeed: &[u8], mask: &mut [u8]) {
    let hLen = H::OUTPUT_LEN;
    // Step 1: if maskLen > 2^32 hLen, output "mask too long".
    debug_assert!((mask.len() as u64) <= (1u64 << 32) * hLen as u64);
    // Steps 2-4: for counter from 0 to ⌈maskLen/hLen⌉ − 1, T = T ∥ Hash(mgfSeed ∥ C) with
    // C = I2OSP(counter, 4), and the mask is the leading maskLen octets of T. Each hLen-byte chunk
    // of the mask is one block of T, written in place; the final, shorter chunk takes the leading
    // bytes of its block, as `do_final_out` truncates to the buffer it is given.
    for (counter, chunk) in mask.chunks_mut(hLen).enumerate() {
        let mut hash = H::default();
        hash.do_update(mgfSeed);
        hash.do_update(&(counter as u32).to_be_bytes()); // step 3.A: C = I2OSP(counter, 4)
        hash.do_final_out(chunk); // step 3.B
    }
}

#[cfg(test)]
mod tests {
    //! RFC 8017 gives no MGF1 test vectors. The expected values were computed with a direct
    //! Python transliteration of Appendix B.2.1's steps over `hashlib.sha256` and
    //! `hashlib.sha512`, not from recall. The mask lengths are H_msg's: 30 (𝑚 for the 128s sets),
    //! 34 (128f, past one SHA-256 block) and 49 (256f, the longest).

    use super::*;
    use bouncycastle_digest::sha2::{SHA256, SHA512};

    /// 0x00, 0x01, ..., 0x2F.
    fn seed() -> [u8; 48] {
        core::array::from_fn(|i| i as u8)
    }

    #[test]
    fn test_mgf1_sha256_one_block() {
        let mut mask = [0u8; 30];
        mgf1::<SHA256>(&seed(), &mut mask);
        assert_eq!(mask, MGF1_SHA256_30);
    }

    #[test]
    fn test_mgf1_sha256_two_blocks() {
        let mut mask = [0u8; 34];
        mgf1::<SHA256>(&seed(), &mut mask);
        assert_eq!(mask, MGF1_SHA256_34);
        // The first block is the one-block mask's.
        assert_eq!(mask[..30], MGF1_SHA256_30);
    }

    #[test]
    fn test_mgf1_sha512() {
        let mut mask = [0u8; 49];
        mgf1::<SHA512>(&seed(), &mut mask);
        assert_eq!(mask, MGF1_SHA512_49);
    }

    const MGF1_SHA256_30: [u8; 30] = [
        0x2a, 0x6c, 0xc1, 0xe3, 0xae, 0x52, 0x90, 0xab, 0xe0, 0xd7, 0x91, 0xfe, 0x71, 0x65, 0x1f,
        0x19, 0x34, 0x2e, 0xfb, 0x98, 0x2d, 0x5f, 0xbb, 0xf4, 0x33, 0x47, 0xa2, 0xb9, 0x0a, 0xdc,
    ];
    const MGF1_SHA256_34: [u8; 34] = [
        0x2a, 0x6c, 0xc1, 0xe3, 0xae, 0x52, 0x90, 0xab, 0xe0, 0xd7, 0x91, 0xfe, 0x71, 0x65, 0x1f,
        0x19, 0x34, 0x2e, 0xfb, 0x98, 0x2d, 0x5f, 0xbb, 0xf4, 0x33, 0x47, 0xa2, 0xb9, 0x0a, 0xdc,
        0x49, 0x57, 0xd0, 0x07,
    ];
    const MGF1_SHA512_49: [u8; 49] = [
        0x41, 0xf0, 0x38, 0xd5, 0xa5, 0xfc, 0xff, 0x56, 0x88, 0x8d, 0x69, 0x38, 0xdc, 0x9a, 0x14,
        0xf6, 0x76, 0xe2, 0xde, 0x28, 0x34, 0x04, 0x7e, 0x59, 0xc0, 0xf9, 0x18, 0x62, 0x4e, 0x7c,
        0xf0, 0xef, 0x3c, 0x72, 0x8e, 0xf7, 0x9f, 0xd2, 0xa0, 0xfe, 0xa0, 0x44, 0x70, 0xdb, 0x0f,
        0xd3, 0x97, 0xe7, 0x22,
    ];
}
