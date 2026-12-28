//! Which kernel each call through an [`Aes`](super::Aes) proof ran, counted by the proof's tier,
//! for the tests that show what a caller's code reaches: the crate's AES
//! self-test at each tier.
//!
//! A kernel that takes a slice takes it in steps (sixteen blocks, then eight, four, two and
//! one, say), and which steps run depends on the slice's length, so for those the lengths of
//! the calls are kept too, and each step is counted where it runs ([`Step`]).
//!
//! The counts exist only in a build with `--cfg bouncycastle_asm_trace` (in `RUSTFLAGS`), which
//! no cargo feature sets and a build with `--cfg bouncycastle_fips_validated` refuses. Without
//! it `hit`, `hit_len` and `step` are empty and inlined, the statics below are not compiled,
//! and this module is private.

/// A kernel as [`Aes`](super::Aes) dispatches to it. The AES block kernels are listed by the
/// number of blocks in the call, since which of them runs depends on it.
#[cfg_attr(not(bouncycastle_asm_trace), allow(dead_code, reason = "named only by a tracing build"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kernel {
    /// `aes::expand_128`, `expand_192` or `expand_256`.
    Expand,
    /// `aes::equivalent_inverse_round_keys`.
    EquivalentInverse,
    /// `aes::encrypt_blocks` on one block.
    AesEncrypt1,
    /// `aes::encrypt_blocks` on two blocks.
    AesEncrypt2,
    /// `aes::encrypt_blocks` on four blocks.
    AesEncrypt4,
    /// `aes::encrypt_blocks` on eight blocks; twice for sixteen on the narrowest tier.
    AesEncrypt8,
    /// `aes::decrypt_blocks` on one block.
    AesDecrypt1,
    /// `aes::decrypt_blocks` on two blocks.
    AesDecrypt2,
    /// `aes::decrypt_blocks` on four blocks.
    AesDecrypt4,
    /// `aes::decrypt_blocks` on eight blocks; twice for sixteen on the narrowest tier.
    AesDecrypt8,
    /// `wide::encrypt_blocks` on eight blocks.
    WideEncrypt8,
    /// `wide::encrypt_blocks` on sixteen blocks.
    WideEncrypt16,
    /// `wide::decrypt_blocks` on eight blocks.
    WideDecrypt8,
    /// `wide::decrypt_blocks` on sixteen blocks.
    WideDecrypt16,
    /// `ghash::mul`.
    GhashMul,
    /// `ghash::mul4`.
    GhashMul4,
    /// `gcm::ghash_blocks`: by fours, then the last one to three blocks.
    GhashBlocks,
    /// `avx512::ghash_blocks` with `H` to `H^16`: by sixteens on ZMM registers, then the rest as
    /// `gcm::ghash_blocks`.
    Avx512GhashBlocks,
    /// `avx512::ghash_blocks` with `H` to `H^8` alone, which runs none of its own loop.
    Avx512GhashBlocksLow,
    /// `gcm::encrypt4`.
    GcmEncrypt4,
    /// `gcm::decrypt4`.
    GcmDecrypt4,
    /// `gcm::encrypt8`.
    GcmEncrypt8,
    /// `gcm::decrypt8`.
    GcmDecrypt8,
    /// `gcm::encrypt16`.
    GcmEncrypt16,
    /// `gcm::decrypt16`.
    GcmDecrypt16,
    /// `avx512::encrypt16`: a call of two or more groups folds each group but the last beside
    /// the next one's AES.
    Avx512Encrypt16,
    /// `avx512::decrypt16`.
    Avx512Decrypt16,
    /// `gcm::encrypt_tail`.
    GcmEncryptTail,
    /// `gcm::decrypt_tail`.
    GcmDecryptTail,
    /// `ctr::ctr_xor`.
    CtrXor,
    /// `wide::ctr_xor`.
    WideCtrXor,
    /// `avx512::ctr_xor`.
    Avx512CtrXor,
}

impl Kernel {
    /// Every kernel, in the order of the discriminants.
    #[cfg(bouncycastle_asm_trace)]
    pub const ALL: [Self; 32] = [
        Self::Expand,
        Self::EquivalentInverse,
        Self::AesEncrypt1,
        Self::AesEncrypt2,
        Self::AesEncrypt4,
        Self::AesEncrypt8,
        Self::AesDecrypt1,
        Self::AesDecrypt2,
        Self::AesDecrypt4,
        Self::AesDecrypt8,
        Self::WideEncrypt8,
        Self::WideEncrypt16,
        Self::WideDecrypt8,
        Self::WideDecrypt16,
        Self::GhashMul,
        Self::GhashMul4,
        Self::GhashBlocks,
        Self::Avx512GhashBlocks,
        Self::Avx512GhashBlocksLow,
        Self::GcmEncrypt4,
        Self::GcmDecrypt4,
        Self::GcmEncrypt8,
        Self::GcmDecrypt8,
        Self::GcmEncrypt16,
        Self::GcmDecrypt16,
        Self::Avx512Encrypt16,
        Self::Avx512Decrypt16,
        Self::GcmEncryptTail,
        Self::GcmDecryptTail,
        Self::CtrXor,
        Self::WideCtrXor,
        Self::Avx512CtrXor,
    ];

    /// The AES-NI forward kernel for a call of `blocks` blocks, which is 1, 2, 4 or 8.
    pub(super) const fn aes_encrypt(blocks: usize) -> Self {
        match blocks {
            1 => Self::AesEncrypt1,
            2 => Self::AesEncrypt2,
            4 => Self::AesEncrypt4,
            _ => Self::AesEncrypt8,
        }
    }

    /// The AES-NI inverse kernel for a call of `blocks` blocks, which is 1, 2, 4 or 8.
    pub(super) const fn aes_decrypt(blocks: usize) -> Self {
        match blocks {
            1 => Self::AesDecrypt1,
            2 => Self::AesDecrypt2,
            4 => Self::AesDecrypt4,
            _ => Self::AesDecrypt8,
        }
    }

    /// The VAES forward kernel for a call of `blocks` blocks, which is 8 or 16.
    #[cfg(bouncycastle_asm_wide)]
    pub(super) const fn wide_encrypt(blocks: usize) -> Self {
        if blocks == 8 { Self::WideEncrypt8 } else { Self::WideEncrypt16 }
    }

    /// The VAES inverse kernel for a call of `blocks` blocks, which is 8 or 16.
    #[cfg(bouncycastle_asm_wide)]
    pub(super) const fn wide_decrypt(blocks: usize) -> Self {
        if blocks == 8 { Self::WideDecrypt8 } else { Self::WideDecrypt16 }
    }
}

/// A step inside a kernel that takes its input more than one way, counted where the kernel
/// takes it, since the length of a call says which steps it should have run and not which it
/// did.
#[cfg_attr(not(bouncycastle_asm_trace), allow(dead_code, reason = "named only by a tracing build"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// `gcm`'s encrypting loop: a group whose keystream has no fold beside it, the first of a
    /// call.
    GcmEncryptFirst,
    /// `gcm`'s encrypting loop: a group encrypted beside the fold of the one before.
    GcmEncryptNext,
    /// `gcm::ghash_fours`: a group of four blocks.
    GhashFour,
    /// `gcm::ghash_fours`: the last one to three blocks.
    GhashRest,
    /// `avx512::encrypt16`: the first group of a call.
    Avx512EncryptFirst,
    /// `avx512::encrypt16`: a group encrypted beside the fold of the one before.
    Avx512EncryptNext,
    /// `avx512::ghash_blocks`: a group of sixteen blocks on ZMM registers.
    Avx512GhashSixteen,
    /// `ctr::xor_from`: a pass of eight blocks.
    CtrEight,
    /// `ctr::xor_from`: a pass of four blocks.
    CtrFour,
    /// `ctr::xor_from`: a pass of two blocks.
    CtrPair,
    /// `ctr::xor_from`: a pass of one block.
    CtrOne,
    /// `wide::ctr_xor`: a pass of sixteen blocks on YMM registers.
    WideCtrSixteen,
    /// `wide::ctr_xor`: a pass of eight blocks on YMM registers.
    WideCtrEight,
    /// `avx512::ctr_xor`: a pass of sixteen blocks on ZMM registers.
    Avx512CtrSixteen,
    /// `avx512::ctr_xor`: a pass of eight blocks on ZMM registers.
    Avx512CtrEight,
}

impl Step {
    /// Every step, in the order of the discriminants.
    #[cfg(bouncycastle_asm_trace)]
    pub const ALL: [Self; 15] = [
        Self::GcmEncryptFirst,
        Self::GcmEncryptNext,
        Self::GhashFour,
        Self::GhashRest,
        Self::Avx512EncryptFirst,
        Self::Avx512EncryptNext,
        Self::Avx512GhashSixteen,
        Self::CtrEight,
        Self::CtrFour,
        Self::CtrPair,
        Self::CtrOne,
        Self::WideCtrSixteen,
        Self::WideCtrEight,
        Self::Avx512CtrSixteen,
        Self::Avx512CtrEight,
    ];
}

/// Counts `step`, for the tier of the call it is part of. Empty unless the build traces.
#[cfg(not(bouncycastle_asm_trace))]
#[inline(always)]
pub(super) fn step(_step: Step) {}

/// Counts a call of `kernel` through a proof of the `tier`th tier. Empty unless the build
/// traces.
#[cfg(not(bouncycastle_asm_trace))]
#[inline(always)]
pub(super) fn hit(_tier: usize, _kernel: Kernel) {}

/// [`hit`] for a kernel given `len` blocks, groups or (a tail kernel) its constant number of
/// blocks. Empty unless the build traces.
#[cfg(not(bouncycastle_asm_trace))]
#[inline(always)]
pub(super) fn hit_len(_tier: usize, _kernel: Kernel, _len: usize) {}

#[cfg(bouncycastle_asm_trace)]
pub use counted::{calls, lengths, steps};
#[cfg(bouncycastle_asm_trace)]
pub(super) use counted::{hit, hit_len, step};

#[cfg(bouncycastle_asm_trace)]
mod counted {
    use super::{Kernel, Step};
    use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

    /// The tiers a proof can be of: AES-NI, VAES and AVX-512, in that order.
    const TIERS: usize = 3;
    /// How many kernels there are.
    const KERNELS: usize = Kernel::ALL.len();

    /// What is kept for one tier and [`Kernel`].
    struct Count {
        calls: AtomicU32,
        lengths: AtomicU64,
    }

    /// One [`Count`] for each tier and [`Kernel`], by the tier's place and the kernel's
    /// discriminant.
    static COUNTS: [[Count; KERNELS]; TIERS] = [const {
        [const { Count { calls: AtomicU32::new(0), lengths: AtomicU64::new(0) } }; KERNELS]
    }; TIERS];

    fn count(tier: usize, kernel: Kernel) -> Option<&'static Count> {
        COUNTS.get(tier).and_then(|row| row.get(kernel as usize))
    }

    /// One count for each tier and [`Step`].
    static STEPS: [[AtomicU32; Step::ALL.len()]; TIERS] =
        [const { [const { AtomicU32::new(0) }; Step::ALL.len()] }; TIERS];

    /// The tier of the last call counted, which is the call a step counted next is part of
    /// while one thread makes the calls.
    static LAST_TIER: AtomicUsize = AtomicUsize::new(0);

    /// Counts `step`, for the tier of the last call counted.
    pub(in crate::asm::x86_64) fn step(step: Step) {
        let tier = LAST_TIER.load(Ordering::Relaxed);
        if let Some(count) = STEPS.get(tier).and_then(|row| row.get(step as usize)) {
            count.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// How many times this process has run `step` in a call through a proof of the `tier`th
    /// tier. Right only while the kernels are called from one thread: a step is counted for
    /// the tier of the last call any thread made.
    pub fn steps(tier: usize, step: Step) -> u32 {
        STEPS
            .get(tier)
            .and_then(|row| row.get(step as usize))
            .map_or(0, |count| count.load(Ordering::Relaxed))
    }

    /// Counts a call of `kernel` through a proof of the `tier`th tier.
    pub(in crate::asm::x86_64) fn hit(tier: usize, kernel: Kernel) {
        LAST_TIER.store(tier, Ordering::Relaxed);
        if let Some(count) = count(tier, kernel) {
            count.calls.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// [`hit`], with the length the kernel was given.
    pub(in crate::asm::x86_64) fn hit_len(tier: usize, kernel: Kernel, len: usize) {
        hit(tier, kernel);
        if let Some(count) = count(tier, kernel) {
            let len = u32::try_from(len).unwrap_or(u32::MAX);
            count.lengths.fetch_or(1 << len.min(63), Ordering::Relaxed);
        }
    }

    /// How many calls of `kernel` this process has made through a proof of the `tier`th tier
    /// (0 is AES-NI, 1 VAES, 2 AVX-512: the order of `Aes::each_tier`), on any thread.
    pub fn calls(tier: usize, kernel: Kernel) -> u32 {
        count(tier, kernel).map_or(0, |count| count.calls.load(Ordering::Relaxed))
    }

    /// Which lengths `hit_len` was given for it: bit `n` for a call of length `n`, and bit 63 for
    /// any of 63 or more.
    pub fn lengths(tier: usize, kernel: Kernel) -> u64 {
        count(tier, kernel).map_or(0, |count| count.lengths.load(Ordering::Relaxed))
    }
}
