//! The hash functions and the LM-OTS and LMS parameter sets of NIST SP 800-208, Section 4, with
//! the typecodes of RFC 8554, Section 8 and RFC 9858, Sections 3 and 4.

use bouncycastle_core::security_strength::SecurityStrength;

/// The bytes of the identifier I of an LMS key pair (RFC 8554, Section 7.1).
pub(in crate::lms) const I_LEN: usize = 16;

/// The greatest n and m, the bytes of a hash output, of any parameter set.
pub(in crate::lms) const MAX_N: usize = 32;

/// The greatest number of levels L of an HSS instance: "The number of levels is denoted as L
/// and is between one and eight, inclusive" (RFC 8554, Section 6).
pub const HSS_MAX_LEVELS: u32 = 8;

/// The length of the longest LMS public key, `u32str(type) || u32str(otstype) || I || T[1]`
/// (RFC 8554, Section 5.3) with m = 32.
pub const LMS_MAX_PK_LEN: usize = 8 + I_LEN + MAX_N;

/// The length of the longest HSS public key, `u32str(L) || pub[0]` (RFC 8554, Section 6.1).
pub const HSS_MAX_PK_LEN: usize = 4 + LMS_MAX_PK_LEN;

/// The length of the longest LMS signature, 12 + n * (p + 1) + m * h bytes (RFC 8554,
/// Algorithm 6a, step 2i), which is that of LMOTS_SHA256_N32_W1 with LMS_SHA256_M32_H25.
pub const LMS_MAX_SIG_LEN: usize = 12 + 32 * (265 + 1) + 32 * 25;

/// The length of the longest HSS signature: seven signed public keys and a signature (RFC 8554,
/// Section 6.2), each of the greatest length.
pub const HSS_MAX_SIG_LEN: usize =
    4 + (HSS_MAX_LEVELS as usize - 1) * (LMS_MAX_SIG_LEN + LMS_MAX_PK_LEN) + LMS_MAX_SIG_LEN;

/// The four hash functions SP 800-208 approves for LMS and HSS (Sections 2.3 and 4). An LMS
/// tree, its LM-OTS keys and every tree of an HSS instance use one of them throughout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(non_camel_case_types)]
pub enum LMSHash {
    /// SHA-256.
    SHA256,
    /// SHA-256/192: "the most significant (i.e., leftmost) 192 bits of the SHA-256 hash".
    SHA256_192,
    /// SHAKE256/256: SHAKE256 with 256 bits of output.
    SHAKE256_256,
    /// SHAKE256/192: SHAKE256 with 192 bits of output.
    SHAKE256_192,
}

impl LMSHash {
    /// The bytes of the function's output: n of an LM-OTS parameter set and m of an LMS one.
    pub const fn output_len(&self) -> usize {
        match self {
            Self::SHA256 | Self::SHAKE256_256 => 32,
            Self::SHA256_192 | Self::SHAKE256_192 => 24,
        }
    }

    /// The function's name as SP 800-208 writes it, such as `SHA-256/192`.
    pub const fn name(&self) -> &'static str {
        match self {
            Self::SHA256 => "SHA-256",
            Self::SHA256_192 => "SHA-256/192",
            Self::SHAKE256_256 => "SHAKE256/256",
            Self::SHAKE256_192 => "SHAKE256/192",
        }
    }

    /// The strength of a signature under this function: that of AES-256 for 256 bits of
    /// output and of AES-192 for 192 (RFC 9858, Section 8).
    pub const fn security_strength(&self) -> SecurityStrength {
        match self.output_len() {
            32 => SecurityStrength::_256bit,
            _ => SecurityStrength::_192bit,
        }
    }
}

/// An LM-OTS parameter set of SP 800-208, Section 4 (RFC 8554, Table 1 and RFC 9858, Table 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LMOTSParameters {
    typecode: u32,
    name: &'static str,
    hash: LMSHash,
    w: u8,
    p: u16,
    ls: u8,
}

impl LMOTSParameters {
    /// The parameter set a typecode names, or `None` for a typecode that is not one of SP
    /// 800-208's.
    pub fn from_typecode(typecode: u32) -> Option<&'static Self> {
        LMOTS_PARAMETER_SETS.iter().find(|set| set.typecode == typecode)
    }

    /// The numeric identifier of the set in IANA's "LM-OTS Signatures" registry.
    pub const fn typecode(&self) -> u32 {
        self.typecode
    }

    /// The name of the set, such as `LMOTS_SHA256_N32_W8`.
    pub const fn name(&self) -> &'static str {
        self.name
    }

    /// The hash function H.
    pub const fn hash(&self) -> LMSHash {
        self.hash
    }

    /// n, the bytes of the output of the hash function.
    pub const fn n(&self) -> usize {
        self.hash.output_len()
    }

    /// w, the width in bits of the Winternitz coefficients: 1, 2, 4 or 8.
    pub const fn w(&self) -> usize {
        self.w as usize
    }

    /// p, the number of n-byte strings in an LM-OTS signature.
    pub const fn p(&self) -> usize {
        self.p as usize
    }

    /// ls, the left shift of the checksum (RFC 8554, Algorithm 2).
    pub(in crate::lms) const fn ls(&self) -> u32 {
        self.ls as u32
    }

    /// The length of an LM-OTS signature, `u32str(type) || C || y[0] || ... || y[p-1]`:
    /// 4 + n * (p + 1) bytes (RFC 8554, Algorithm 4b, step 2c).
    pub const fn sig_len(&self) -> usize {
        4 + self.n() * (self.p() + 1)
    }
}

/// An LMS parameter set of SP 800-208, Section 4 (RFC 8554, Table 2 and RFC 9858, Table 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LMSParameters {
    typecode: u32,
    name: &'static str,
    hash: LMSHash,
    h: u8,
}

impl LMSParameters {
    /// The parameter set a typecode names, or `None` for a typecode that is not one of SP
    /// 800-208's.
    pub fn from_typecode(typecode: u32) -> Option<&'static Self> {
        LMS_PARAMETER_SETS.iter().find(|set| set.typecode == typecode)
    }

    /// The numeric identifier of the set in IANA's "Leighton-Micali Signatures (LMS)" registry.
    pub const fn typecode(&self) -> u32 {
        self.typecode
    }

    /// The name of the set, such as `LMS_SHA256_M32_H10`.
    pub const fn name(&self) -> &'static str {
        self.name
    }

    /// The hash function H.
    pub const fn hash(&self) -> LMSHash {
        self.hash
    }

    /// m, the bytes of each node of the tree.
    pub const fn m(&self) -> usize {
        self.hash.output_len()
    }

    /// h, the height of the tree, which has 2^h leaves: 5, 10, 15, 20 or 25.
    pub const fn h(&self) -> usize {
        self.h as usize
    }

    /// The length of an LMS public key, `u32str(type) || u32str(otstype) || I || T[1]`:
    /// 24 + m bytes (RFC 8554, Algorithm 6, step 2d).
    pub const fn pk_len(&self) -> usize {
        8 + I_LEN + self.m()
    }
}

const fn lmots(
    typecode: u32,
    name: &'static str,
    hash: LMSHash,
    w: u8,
    p: u16,
    ls: u8,
) -> LMOTSParameters {
    LMOTSParameters { typecode, name, hash, w, p, ls }
}

const fn lms(typecode: u32, name: &'static str, hash: LMSHash, h: u8) -> LMSParameters {
    LMSParameters { typecode, name, hash, h }
}

/// The LM-OTS parameter sets of SP 800-208, Tables 1, 3, 5 and 7. The first four rows are RFC
/// 8554, Table 1, with the identifiers of its Table 4; the rest are RFC 9858, Table 1, where
/// SP 800-208 says "TBD".
pub const LMOTS_PARAMETER_SETS: [LMOTSParameters; 16] = [
    lmots(0x0000_0001, "LMOTS_SHA256_N32_W1", LMSHash::SHA256, 1, 265, 7),
    lmots(0x0000_0002, "LMOTS_SHA256_N32_W2", LMSHash::SHA256, 2, 133, 6),
    lmots(0x0000_0003, "LMOTS_SHA256_N32_W4", LMSHash::SHA256, 4, 67, 4),
    lmots(0x0000_0004, "LMOTS_SHA256_N32_W8", LMSHash::SHA256, 8, 34, 0),
    lmots(0x0000_0005, "LMOTS_SHA256_N24_W1", LMSHash::SHA256_192, 1, 200, 8),
    lmots(0x0000_0006, "LMOTS_SHA256_N24_W2", LMSHash::SHA256_192, 2, 101, 6),
    lmots(0x0000_0007, "LMOTS_SHA256_N24_W4", LMSHash::SHA256_192, 4, 51, 4),
    lmots(0x0000_0008, "LMOTS_SHA256_N24_W8", LMSHash::SHA256_192, 8, 26, 0),
    lmots(0x0000_0009, "LMOTS_SHAKE_N32_W1", LMSHash::SHAKE256_256, 1, 265, 7),
    lmots(0x0000_000A, "LMOTS_SHAKE_N32_W2", LMSHash::SHAKE256_256, 2, 133, 6),
    lmots(0x0000_000B, "LMOTS_SHAKE_N32_W4", LMSHash::SHAKE256_256, 4, 67, 4),
    lmots(0x0000_000C, "LMOTS_SHAKE_N32_W8", LMSHash::SHAKE256_256, 8, 34, 0),
    lmots(0x0000_000D, "LMOTS_SHAKE_N24_W1", LMSHash::SHAKE256_192, 1, 200, 8),
    lmots(0x0000_000E, "LMOTS_SHAKE_N24_W2", LMSHash::SHAKE256_192, 2, 101, 6),
    lmots(0x0000_000F, "LMOTS_SHAKE_N24_W4", LMSHash::SHAKE256_192, 4, 51, 4),
    lmots(0x0000_0010, "LMOTS_SHAKE_N24_W8", LMSHash::SHAKE256_192, 8, 26, 0),
];

/// The LMS parameter sets of SP 800-208, Tables 2, 4, 6 and 8. The first five rows are RFC
/// 8554, Table 2, with the identifiers of its Table 5; the rest are RFC 9858, Table 2, where
/// SP 800-208 says "TBD".
pub const LMS_PARAMETER_SETS: [LMSParameters; 20] = [
    lms(0x0000_0005, "LMS_SHA256_M32_H5", LMSHash::SHA256, 5),
    lms(0x0000_0006, "LMS_SHA256_M32_H10", LMSHash::SHA256, 10),
    lms(0x0000_0007, "LMS_SHA256_M32_H15", LMSHash::SHA256, 15),
    lms(0x0000_0008, "LMS_SHA256_M32_H20", LMSHash::SHA256, 20),
    lms(0x0000_0009, "LMS_SHA256_M32_H25", LMSHash::SHA256, 25),
    lms(0x0000_000A, "LMS_SHA256_M24_H5", LMSHash::SHA256_192, 5),
    lms(0x0000_000B, "LMS_SHA256_M24_H10", LMSHash::SHA256_192, 10),
    lms(0x0000_000C, "LMS_SHA256_M24_H15", LMSHash::SHA256_192, 15),
    lms(0x0000_000D, "LMS_SHA256_M24_H20", LMSHash::SHA256_192, 20),
    lms(0x0000_000E, "LMS_SHA256_M24_H25", LMSHash::SHA256_192, 25),
    lms(0x0000_000F, "LMS_SHAKE_M32_H5", LMSHash::SHAKE256_256, 5),
    lms(0x0000_0010, "LMS_SHAKE_M32_H10", LMSHash::SHAKE256_256, 10),
    lms(0x0000_0011, "LMS_SHAKE_M32_H15", LMSHash::SHAKE256_256, 15),
    lms(0x0000_0012, "LMS_SHAKE_M32_H20", LMSHash::SHAKE256_256, 20),
    lms(0x0000_0013, "LMS_SHAKE_M32_H25", LMSHash::SHAKE256_256, 25),
    lms(0x0000_0014, "LMS_SHAKE_M24_H5", LMSHash::SHAKE256_192, 5),
    lms(0x0000_0015, "LMS_SHAKE_M24_H10", LMSHash::SHAKE256_192, 10),
    lms(0x0000_0016, "LMS_SHAKE_M24_H15", LMSHash::SHAKE256_192, 15),
    lms(0x0000_0017, "LMS_SHAKE_M24_H20", LMSHash::SHAKE256_192, 20),
    lms(0x0000_0018, "LMS_SHAKE_M24_H25", LMSHash::SHAKE256_192, 25),
];

// What the code relies on of the tables: Q || Cksm(Q) holds the p coefficients of every LM-OTS
// set, u = n * 8 / w of them from Q and the other v from the checksum's two bytes (RFC 8554,
// Section 4.4 and Appendix B), the checksum fits its 16 bits, and no signature is longer than
// the lengths above.
const _: () = {
    let mut longest = 0;
    let mut i = 0;
    while i < LMOTS_PARAMETER_SETS.len() {
        let set = &LMOTS_PARAMETER_SETS[i];
        assert!(set.n() <= MAX_N);
        assert!(set.w() == 1 || set.w() == 2 || set.w() == 4 || set.w() == 8);
        let u = set.n() * 8 / set.w();
        assert!(set.p() > u && set.p() * set.w() <= (set.n() + 2) * 8);
        // Every bit of the greatest checksum is in a coefficient, and it does not overflow.
        let max_sum = u * ((1 << set.w()) - 1);
        assert!(max_sum << set.ls() <= 0xFFFF);
        assert!(max_sum >> ((set.p() - u) * set.w()) == 0);
        assert!(set.ls() as usize == 16 - (set.p() - u) * set.w());
        if set.sig_len() > longest {
            longest = set.sig_len();
        }
        i += 1;
    }
    assert!(LMS_MAX_SIG_LEN == 8 + longest + MAX_N * 25);
    let mut i = 0;
    while i < LMS_PARAMETER_SETS.len() {
        let set = &LMS_PARAMETER_SETS[i];
        assert!(set.m() <= MAX_N && set.h() <= 25 && set.pk_len() <= LMS_MAX_PK_LEN);
        i += 1;
    }
};
