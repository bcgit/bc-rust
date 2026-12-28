//! [`Aes`]: the proof that the CPU has the instructions, and the safe way into the
//! kernels.
//!
//! [`Aes::detect`] reads a feature word computed from the `CPUID` instruction, which every
//! x86-64 CPU has and which needs no operating system, and from `XCR0`, which says which
//! register state the operating system saves; [`FEATURES`] caches it. The proof records a tier:
//! the widest kernels the CPU allows, chosen once, when the proof is made.
//!
//! # What each proof requires
//!
//! A kernel's `#[target_feature]` attribute says what the compiler may emit; the proof's query
//! set says what the CPU is known to have. The query set must cover the attribute set, and may
//! be longer. The attribute set is the one rustc enables, which is the features named and
//! everything they imply (rustc 1.88 and 1.100: `sse4.1` implies `ssse3`, `sse3` and `sse2`;
//! `avx2` implies `avx` and `sse4.2`; `avx512f` implies `fma` and `f16c`), and the proof asks
//! for every one of them.
//!
//! | Tier | Kernel attribute | `declared()` | `CPUID` and `XCR0` |
//! |---|---|---|---|
//! | [`Aes`], every tier | `aes,pclmulqdq,sse4.1` | `target_feature` = `aes`, `pclmulqdq` and `sse4.1` | leaf 1 `ECX` bits 0 (`SSE3`), 1 (`PCLMULQDQ`), 9 (`SSSE3`), 19 (`SSE4.1`), 25 (`AES`); `EDX` bit 26 (`SSE2`) |
//! | `Tier::Vaes`, under `cfg(bouncycastle_asm_wide)` | `aes,pclmulqdq,sse4.1,avx2,vaes` | the above and `avx2` and `vaes` | the above; leaf 1 `ECX` bits 20 (`SSE4.2`), 26 (`XSAVE`), 27 (`OSXSAVE`), 28 (`AVX`); leaf 7 `EBX` bit 5 (`AVX2`), `ECX` bit 9 (`VAES`); `XCR0` bits 1 (SSE) and 2 (AVX) |
//! | `Tier::Avx512`, under the same cfg | `aes,pclmulqdq,sse4.1,avx2,vaes,vpclmulqdq,avx512f,avx512bw,avx512vl` | the above and `vpclmulqdq`, `avx512f`, `avx512bw`, `avx512vl` | the above; leaf 1 `ECX` bits 12 (`FMA`), 29 (`F16C`); leaf 7 `EBX` bits 16 (`AVX512F`), 30 (`AVX512BW`), 31 (`AVX512VL`), `ECX` bit 10 (`VPCLMULQDQ`); `XCR0` bits 5 (opmask), 6 (`ZMM_Hi256`), 7 (`Hi16_ZMM`) |
//!
//! The XMM registers are part of the x86-64 base, saved by every operating system the target
//! runs on, so the first row asks nothing of the operating system. The YMM, ZMM and opmask
//! registers are not: the wide tiers need `XCR0` to say the operating system saves them, and
//! `XCR0` is read only when `OSXSAVE` says the operating system has enabled `XGETBV`.
//! [`Aes::detect`] returns the widest tier the CPU and the operating system report, and this
//! crate has no switch to turn one off: a caller that wants a narrower one takes it from
//! [`Aes::each_tier`], as the crate's engine cap does.
//!
//! # Audit of the `unsafe` sites
//!
//! | # | Site | Value reaching it | Preconditions | Guarantee | Pinned by |
//! |---|---|---|---|---|---|
//! | 1 | `V128::from_bytes`: `_mm_loadu_si128` | `&[u8; 16]` | pointer valid for 16 bytes of reads; SSE2 | the type; the function's `#[target_feature]`, reached only through a proof | `tests/aes_kernel_tests.rs` and every other kernel test |
//! | 2 | `V128::to_bytes`: `_mm_storeu_si128` | local `[u8; 16]` | pointer valid for 16 bytes of writes; SSE2 | the same | the same |
//! | 3-5 | `Aes::expand_128`, `expand_192`, `expand_256` | `&[u8; 16]`, `&[u8; 24]`, `&[u8; 32]`, and the `&mut` round keys of that size | AES-NI, PCLMULQDQ, SSE4.1 | `self` exists: only `detect()`, which queries all three, or `declared()` under a cfg naming them builds one | `tests/aes_kernel_tests.rs`, FIPS 197 Appendix A |
//! | 6 | `Aes::equivalent_inverse_round_keys` | `&[Block; N]`, `&mut [Block; N]` | the same; `N` in {11, 13, 15} | the proof; a const assert on `N` | Appendix C |
//! | 7 | `Aes::encrypt_blocks` | `&[Block; N]`, `&mut [Block; B]` | the same; `B` in {1, 2, 4, 8, 16}; for `wide::encrypt_blocks`, AVX2, VAES and the YMM state saved | the proof; const asserts on `N` and `B`; the wide kernel only for a `Tier::Vaes` proof and `B` of 8 or 16; sixteen blocks on the narrow tier as two eight-block calls | Appendices B and C, SP 800-38A F.1, `the_widest_tier_matches_the_narrowest`, the aes crate's agreement tests |
//! | 8 | `Aes::decrypt_blocks` | the same | the same | the same | the same |
//! | 9 | `Aes::ghash_mul` | two `&[u64; 2]` | PCLMULQDQ, SSE4.1 | the proof | `tests/ghash_kernel_tests.rs`, against Algorithm 1 |
//! | 10 | `Aes::ghash_mul4` | two `&[[u64; 2]; 4]` | the same | the proof | `tests/ghash_kernel_tests.rs`, against four `mul`s |
//! | 10a | `Aes::gcm_encrypt8`, `gcm_decrypt8`, and their `_interleaved` names | `&[Block; N]`, `&[u8; 12]`, `&[[Power; 4]; 2]`, `&mut Element`, `&mut [[Block; 8]]` | AES-NI, PCLMULQDQ, SSE4.1; `N` in {11, 13, 15} | the proof; a const assert on `N`; the groups are walked by iterator, never indexed | `tests/gcm_kernel_tests.rs`, against `encrypt_blocks` and `ghash_mul`; the symmetric crate's GCM agreement, split-input and vector tests |
//! | 10b | `Aes::gcm_encrypt4`, `gcm_decrypt4` | the same with `&[Power; 4]` and `&mut [[Block; 4]]` | the same | the same | the same |
//! | 10c | `Aes::gcm_encrypt16`, `gcm_decrypt16` | the same with `&[[Power; 4]; 4]` and `&mut [[Block; 16]]` | the same; for `avx512::*16`, the AVX-512 tier's features and the YMM, opmask and ZMM state saved | the same; the AVX-512 kernels only for a `Tier::Avx512` proof | `tests/gcm_kernel_tests.rs` at every tier the CPU allows; the symmetric crate's GCM agreement, split-input and vector tests |
//! | 10d | `Aes::ctr_xor` | `&[Block; N]`, `&[u8; 16]`, `u64`, `&mut [Block]` | AES-NI, PCLMULQDQ, SSE4.1; `N` in {11, 13, 15}; for `wide::ctr_xor` and `avx512::ctr_xor`, their tier's features and state | the proof; a const assert on `N`; the blocks are walked in fixed-length chunks, never indexed; the wide kernels only for a proof of their tier | `tests/ctr_kernel_tests.rs` at every tier the CPU allows; the symmetric crate's CTR vector, seek and split-input tests |
//! | 10e | `Aes::ghash_blocks` | `&[[Power; 4]; R]`, `&mut Element`, `&[Block]` | the proof's features, for `avx512::ghash_blocks` that tier's features and state; `R` in {2, 4} | the proof; a const assert on `R`; the blocks are walked in fixed-length chunks, never indexed | `tests/ghash_kernel_tests.rs` against `ghash_mul` one block at a time at every tier; the symmetric crate's GMAC and long-AAD split-input tests and the GCM/GMAC vector suites |
//! | 10f | `Aes::gcm_encrypt_tail`, `gcm_decrypt_tail` | `&[Block; N]`, `&[u8; 12]`, `&[Power; 4]`, `&mut Element`, `&mut [Block; B]` | the proof's features; `N` in {11, 13, 15}; `B` in {1, 2, 3} | the proof; const asserts on `N` and `B` | `tests/gcm_kernel_tests.rs` against `encrypt_blocks` and `ghash_mul`, across the 2^32 wrap at every tier; the symmetric crate's GCM split-input and agreement tests |
//! | 11 | `probe`: `__cpuid`, `__cpuid_count`, `_xgetbv` | the leaf numbers 0, 1 and 7; `XCR0`'s index 0 | `CPUID` exists, as on every x86-64 CPU; `XGETBV` only with `CR4.OSXSAVE` set | integers in and out; leaves 1 and 7 read only if leaf 0 reports them; `XGETBV` only if leaf 1 reports `XSAVE` and `OSXSAVE` | `tests/x86_64_detect_matches_std.rs`; the parser tests |

#![allow(unsafe_code)]

use super::aes;
use super::ctr;
use super::gcm;
use super::ghash;
use super::trace::{self, Kernel};
use crate::asm::cache::FeatureCache;
use crate::asm::{Block, Element, Power, RoundKeys128, RoundKeys192, RoundKeys256};
use core::arch::x86_64::{__cpuid, __cpuid_count, _xgetbv};

/// The bit for [`Aes`] in the feature word: AES-NI, `PCLMULQDQ`, SSE4.1, SSSE3, SSE3 and SSE2.
const AES: u32 = 1 << 0;
/// The bit for the VAES tier: SSE4.2, AVX, AVX2 and VAES, with the operating system saving the YMM
/// state. Computed on every build; only one with `cfg(bouncycastle_asm_wide)` has the tier.
#[cfg_attr(not(bouncycastle_asm_wide), allow(dead_code, reason = "no wide tier in this build"))]
const VAES: u32 = 1 << 1;
/// The bit for the AVX-512 tier: the VAES tier's features, FMA, F16C and AVX-512 F, BW and VL, VAES and
/// VPCLMULQDQ on ZMM registers, with the operating system saving the opmask and ZMM state.
#[cfg_attr(not(bouncycastle_asm_wide), allow(dead_code, reason = "no wide tier in this build"))]
const AVX512: u32 = 1 << 2;

/// The CPU's feature word, probed on the first [`Aes::detect`] and cached.
static FEATURES: FeatureCache = FeatureCache::new();

/// The widest set of kernels a proof allows, fixed when the proof is made. Which kernel a
/// method runs depends on this and on nothing else: never on the key or the data.
///
/// `repr(u8)` keeps it one byte in a build with the one tier (before Rust 1.89), where it would
/// otherwise be zero-sized, so the layout of every key holding a proof is the same on each
/// compiler.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
enum Tier {
    /// AES-NI, `PCLMULQDQ` and SSE4.1 on XMM registers: every kernel.
    Sse,
    /// VAES on YMM registers, two blocks to a register, for eight or sixteen blocks of AES:
    /// bc-fips's `vaes` tier. Only in a build whose compiler has the instructions' intrinsics,
    /// `cfg(bouncycastle_asm_wide)` (Rust 1.89 and later).
    #[cfg(bouncycastle_asm_wide)]
    Vaes,
    /// The VAES tier, and GCM's bulk loops on ZMM registers, sixteen blocks at a time with
    /// `VAESENC` and `VPCLMULQDQ`: bc-fips's `vaesf` tier. Only under the same cfg.
    #[cfg(bouncycastle_asm_wide)]
    Avx512,
}

/// The tier a build declares: every CPU it may run on has it.
#[cfg(bouncycastle_asm_wide)]
const DECLARED_TIER: Tier = if cfg!(all(
    target_feature = "avx2",
    target_feature = "vaes",
    target_feature = "vpclmulqdq",
    target_feature = "avx512f",
    target_feature = "avx512bw",
    target_feature = "avx512vl"
)) {
    Tier::Avx512
} else if cfg!(all(target_feature = "avx2", target_feature = "vaes")) {
    Tier::Vaes
} else {
    Tier::Sse
};
/// The tier a build declares: every CPU it may run on has it.
#[cfg(not(bouncycastle_asm_wide))]
const DECLARED_TIER: Tier = Tier::Sse;

/// The widest tier the feature word allows, in this build.
fn tier_of(features: u32) -> Tier {
    #[cfg(bouncycastle_asm_wide)]
    if features & AVX512 != 0 {
        return Tier::Avx512;
    }
    #[cfg(bouncycastle_asm_wide)]
    if features & VAES != 0 {
        return Tier::Vaes;
    }
    let _ = features;
    Tier::Sse
}

/// The feature word from `CPUID` leaves 0, 1 and 7 and, where the operating system has enabled
/// `XGETBV`, `XCR0`.
fn probe() -> u32 {
    // `__cpuid` and `__cpuid_count` need an `unsafe` block in older releases of `core` and not in
    // newer ones, which warn that the block is unused.
    // SAFETY: `CPUID` exists on every x86-64 CPU, and leaf 0 is defined on every one; leaves 1
    // and 7 are asked for only when leaf 0 reports them. `XGETBV` is executed only when leaf 1
    // reports `XSAVE` and `OSXSAVE`, that is when the operating system has set `CR4.OSXSAVE`,
    // without which it faults; `_xgetbv`'s `#[target_feature(enable = "xsave")]` is met by the
    // same bits. Integers go in and out.
    #[allow(unused_unsafe)]
    let words = unsafe {
        let max_leaf = __cpuid(0).eax;
        if max_leaf < 1 {
            None
        } else {
            let l1 = __cpuid(1);
            let l7 = if max_leaf >= 7 { Some(__cpuid_count(7, 0)) } else { None };
            let os_xsave = leaf1::ECX_XSAVE | leaf1::ECX_OSXSAVE;
            let xcr0 = if l1.ecx & os_xsave == os_xsave { _xgetbv(0) } else { 0 };
            Some((l1.ecx, l1.edx, l7.map_or(0, |l| l.ebx), l7.map_or(0, |l| l.ecx), xcr0))
        }
    };
    match words {
        Some((ecx, edx, ebx7, ecx7, xcr0)) => features_from_cpuid(ecx, edx, ebx7, ecx7, xcr0),
        None => 0,
    }
}

/// `CPUID` leaf 1 `ECX` and `EDX` bits, from the Intel SDM, Vol. 2A, Tables 3-10 and 3-11.
mod leaf1 {
    pub(crate) const ECX_SSE3: u32 = 1 << 0;
    pub(crate) const ECX_PCLMULQDQ: u32 = 1 << 1;
    pub(crate) const ECX_SSSE3: u32 = 1 << 9;
    pub(crate) const ECX_FMA: u32 = 1 << 12;
    pub(crate) const ECX_SSE41: u32 = 1 << 19;
    pub(crate) const ECX_SSE42: u32 = 1 << 20;
    pub(crate) const ECX_AES: u32 = 1 << 25;
    pub(crate) const ECX_XSAVE: u32 = 1 << 26;
    pub(crate) const ECX_OSXSAVE: u32 = 1 << 27;
    pub(crate) const ECX_AVX: u32 = 1 << 28;
    pub(crate) const ECX_F16C: u32 = 1 << 29;
    pub(crate) const EDX_SSE2: u32 = 1 << 26;
}

/// `CPUID` leaf 7 sub-leaf 0 `EBX` and `ECX` bits, from the same volume.
mod leaf7 {
    pub(crate) const EBX_AVX2: u32 = 1 << 5;
    pub(crate) const EBX_AVX512F: u32 = 1 << 16;
    pub(crate) const EBX_AVX512BW: u32 = 1 << 30;
    pub(crate) const EBX_AVX512VL: u32 = 1 << 31;
    pub(crate) const ECX_VAES: u32 = 1 << 9;
    pub(crate) const ECX_VPCLMULQDQ: u32 = 1 << 10;
}

/// `XCR0` bits (Intel SDM, Vol. 1, Sec 13.3): the register state the operating system saves.
mod xcr0 {
    pub(crate) const SSE: u64 = 1 << 1;
    pub(crate) const AVX: u64 = 1 << 2;
    pub(crate) const OPMASK: u64 = 1 << 5;
    pub(crate) const ZMM_HI256: u64 = 1 << 6;
    pub(crate) const HI16_ZMM: u64 = 1 << 7;
}

/// The feature word from `CPUID` leaf 1's `ECX` and `EDX`, leaf 7's `EBX` and `ECX` (0 where the
/// CPU has no leaf 7) and `XCR0` (0 where the operating system has not enabled `XGETBV`).
fn features_from_cpuid(ecx: u32, edx: u32, ebx7: u32, ecx7: u32, xcr0: u64) -> u32 {
    let ecx_needed = leaf1::ECX_SSE3
        | leaf1::ECX_PCLMULQDQ
        | leaf1::ECX_SSSE3
        | leaf1::ECX_SSE41
        | leaf1::ECX_AES;
    let mut features = 0;
    if ecx & ecx_needed == ecx_needed && edx & leaf1::EDX_SSE2 != 0 {
        features |= AES;
        // AVX needs the operating system to save the YMM state as well as the CPU to have it;
        // `OSXSAVE` says `XCR0` can be read, and `XCR0` says what it saves.
        // SSE4.2 is among what rustc enables with `avx2`.
        let avx_ecx = leaf1::ECX_SSE42 | leaf1::ECX_XSAVE | leaf1::ECX_OSXSAVE | leaf1::ECX_AVX;
        let os_ymm = xcr0::SSE | xcr0::AVX;
        if ecx & avx_ecx == avx_ecx
            && xcr0 & os_ymm == os_ymm
            && ebx7 & leaf7::EBX_AVX2 != 0
            && ecx7 & leaf7::ECX_VAES != 0
        {
            features |= VAES;
            // AVX-512 needs the opmask registers and both halves of the ZMM state saved too.
            // FMA and F16C are among what rustc enables with `avx512f`.
            let ecx_512 = leaf1::ECX_FMA | leaf1::ECX_F16C;
            let ebx7_512 = leaf7::EBX_AVX512F | leaf7::EBX_AVX512BW | leaf7::EBX_AVX512VL;
            let os_zmm = xcr0::OPMASK | xcr0::ZMM_HI256 | xcr0::HI16_ZMM;
            if ecx & ecx_512 == ecx_512
                && ebx7 & ebx7_512 == ebx7_512
                && ecx7 & leaf7::ECX_VPCLMULQDQ != 0
                && xcr0 & os_zmm == os_zmm
            {
                features |= AVX512;
            }
        }
    }
    features
}

/// Proof that the CPU running this code has AES-NI, `PCLMULQDQ` and SSE4.1 (with SSSE3, SSE3
/// and SSE2), and which wider set of kernels it may run.
///
/// A value exists only if [`detect`](Self::detect) found the instructions or the build declared
/// them, so holding one is what makes the `#[target_feature]` kernels in [`aes`], [`ghash`] and
/// [`gcm`] safe to call; its methods are those kernels, and where the build has the VAES tier
/// and the CPU has VAES and AVX2 with the operating system saving the YMM registers, eight- and
/// sixteen-block AES runs on them. It is one byte and `Copy`: check once and keep it beside the
/// data it will be used on.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Aes(Tier);

impl Aes {
    /// Counts a call of `kernel` through this proof, in a build that traces
    /// (`--cfg bouncycastle_asm_trace`); nothing otherwise.
    #[inline(always)]
    fn hit(self, kernel: Kernel) {
        trace::hit(self.0 as usize, kernel);
    }

    /// [`hit`](Self::hit) for a kernel given `len` blocks or groups.
    #[inline(always)]
    fn hit_len(self, kernel: Kernel, len: usize) {
        trace::hit_len(self.0 as usize, kernel, len);
    }

    /// `Some` if the CPU has the instructions.
    ///
    /// When the build declares them (`target_feature` = `aes`, `pclmulqdq` and `sse4.1`) this
    /// is always `Some`. Either way it asks `CPUID` on the first call and caches the answer, for
    /// the wider kernels the build does not declare.
    #[inline]
    pub(crate) fn detect() -> Option<Self> {
        let features = FEATURES.get(probe);
        let base = cfg!(all(
            target_feature = "aes",
            target_feature = "pclmulqdq",
            target_feature = "sse4.1"
        )) || features & AES != 0;
        base.then_some(Self(tier_of(features).max(DECLARED_TIER)))
    }

    /// The proof, without a check: the build declares the instructions, so every CPU it may run
    /// on has them. Its tier is the widest the build declares, and no wider.
    #[cfg(all(target_feature = "aes", target_feature = "pclmulqdq", target_feature = "sse4.1"))]
    #[inline]
    pub(crate) const fn declared() -> Self {
        Self(DECLARED_TIER)
    }

    /// The same proof limited to the narrowest kernels, which every proof allows: for tests that
    /// compare the tiers on one CPU.
    #[cfg(test)]
    #[inline]
    pub(crate) const fn narrowest(self) -> Self {
        Self(Tier::Sse)
    }

    /// The tier's name, `"sse"`, `"vaes"` or `"avx512"`: for tests that check detection picked
    /// the tier the CPU and the build allow.
    #[cfg(test)]
    pub(crate) fn tier_name(self) -> &'static str {
        match self.0 {
            Tier::Sse => "sse",
            #[cfg(bouncycastle_asm_wide)]
            Tier::Vaes => "vaes",
            #[cfg(bouncycastle_asm_wide)]
            Tier::Avx512 => "avx512",
        }
    }

    /// This proof at each tier from the narrowest up to its own, narrowest first. Every one is a
    /// proof of what the CPU has, so a caller may keep any of them: the crate takes one below
    /// the widest to honour its engine cap, and its AES self-test runs each.
    pub(crate) fn each_tier(self) -> impl Iterator<Item = Self> {
        let all = [
            Some(Tier::Sse),
            #[cfg(bouncycastle_asm_wide)]
            Some(Tier::Vaes),
            #[cfg(bouncycastle_asm_wide)]
            Some(Tier::Avx512),
        ];
        all.into_iter().flatten().filter(move |t| *t <= self.0).map(Self)
    }

    /// [`aes::expand_128`].
    ///
    /// A key of any other length does not compile.
    #[inline]
    pub(crate) fn expand_128(self, key: &[u8; 16], w: &mut RoundKeys128) {
        self.hit(Kernel::Expand);
        // SAFETY: the callee's `#[target_feature]` needs AES-NI, PCLMULQDQ and SSE4.1, present
        // because `self` exists: only `detect()`, which queries them, or `declared()` under a
        // cfg naming all three builds one.
        unsafe { aes::expand_128(key, w) }
    }

    /// [`aes::expand_192`].
    #[inline]
    pub(crate) fn expand_192(self, key: &[u8; 24], w: &mut RoundKeys192) {
        self.hit(Kernel::Expand);
        // SAFETY: the callee's `#[target_feature]` needs AES-NI, PCLMULQDQ and SSE4.1, present
        // because `self` exists: only `detect()`, which queries them, or `declared()` under a
        // cfg naming all three builds one.
        unsafe { aes::expand_192(key, w) }
    }

    /// [`aes::expand_256`].
    #[inline]
    pub(crate) fn expand_256(self, key: &[u8; 32], w: &mut RoundKeys256) {
        self.hit(Kernel::Expand);
        // SAFETY: the callee's `#[target_feature]` needs AES-NI, PCLMULQDQ and SSE4.1, present
        // because `self` exists: only `detect()`, which queries them, or `declared()` under a
        // cfg naming all three builds one.
        unsafe { aes::expand_256(key, w) }
    }

    /// [`aes::equivalent_inverse_round_keys`].
    ///
    /// A schedule of other than 11, 13 or 15 round keys does not compile.
    #[inline]
    pub(crate) fn equivalent_inverse_round_keys<const N: usize>(
        self,
        w: &[Block; N],
        dw: &mut [Block; N],
    ) {
        self.hit(Kernel::EquivalentInverse);
        // SAFETY: the callee's `#[target_feature]` needs AES-NI, PCLMULQDQ and SSE4.1, present
        // because `self` exists: only `detect()`, which queries them, or `declared()` under a
        // cfg naming all three builds one.
        unsafe { aes::equivalent_inverse_round_keys(w, dw) }
    }

    /// [`aes::encrypt_blocks`]; for eight or sixteen blocks on a proof of the VAES tier, its YMM
    /// form in the `wide` module.
    ///
    /// Other than one, two, four, eight or sixteen blocks does not compile.
    #[inline]
    pub(crate) fn encrypt_blocks<const N: usize, const B: usize>(
        self,
        w: &[Block; N],
        blocks: &mut [Block; B],
    ) {
        // SAFETY: the callee's `#[target_feature]` needs AES-NI, PCLMULQDQ and SSE4.1, present
        // because `self` exists: only `detect()`, which queries them, or `declared()` under a
        // cfg naming all three builds one. `wide::encrypt_blocks` needs AVX2 and VAES as well, with
        // the YMM state saved, and runs only for a proof of the VAES tier or the AVX-512 tier above it, which `detect()` makes
        // only when `CPUID` and `XCR0` report all of them and `declared()` only under a cfg naming
        // `avx2` and `vaes`. Which one runs depends on the tier and the constant `B`, never on the
        // key or the data.
        unsafe {
            match self.0 {
                #[cfg(bouncycastle_asm_wide)]
                Tier::Vaes | Tier::Avx512 if B >= 8 => {
                    self.hit(Kernel::wide_encrypt(B));
                    super::wide::encrypt_blocks(w, blocks)
                }
                // Sixteen XMM states and a round key do not fit the sixteen XMM registers, so
                // sixteen blocks go as two eight-block calls on this tier.
                _ if B == 16 => {
                    for eight in blocks.as_chunks_mut::<8>().0 {
                        self.hit(Kernel::AesEncrypt8);
                        aes::encrypt_blocks(w, eight);
                    }
                }
                _ => {
                    self.hit(Kernel::aes_encrypt(B));
                    aes::encrypt_blocks(w, blocks)
                }
            }
        }
    }

    /// [`aes::decrypt_blocks`]; for eight or sixteen blocks on a proof of the VAES tier, its YMM
    /// form in the `wide` module.
    #[inline]
    pub(crate) fn decrypt_blocks<const N: usize, const B: usize>(
        self,
        dw: &[Block; N],
        blocks: &mut [Block; B],
    ) {
        // SAFETY: the callee's `#[target_feature]` needs AES-NI, PCLMULQDQ and SSE4.1, present
        // because `self` exists: only `detect()`, which queries them, or `declared()` under a
        // cfg naming all three builds one. `wide::decrypt_blocks` needs AVX2 and VAES as well, with
        // the YMM state saved, and runs only for a proof of the VAES tier or the AVX-512 tier above it, which `detect()` makes
        // only when `CPUID` and `XCR0` report all of them and `declared()` only under a cfg naming
        // `avx2` and `vaes`. Which one runs depends on the tier and the constant `B`, never on the
        // key or the data.
        unsafe {
            match self.0 {
                #[cfg(bouncycastle_asm_wide)]
                Tier::Vaes | Tier::Avx512 if B >= 8 => {
                    self.hit(Kernel::wide_decrypt(B));
                    super::wide::decrypt_blocks(dw, blocks)
                }
                // Sixteen XMM states and a round key do not fit the sixteen XMM registers, so
                // sixteen blocks go as two eight-block calls on this tier.
                _ if B == 16 => {
                    for eight in blocks.as_chunks_mut::<8>().0 {
                        self.hit(Kernel::AesDecrypt8);
                        aes::decrypt_blocks(dw, eight);
                    }
                }
                _ => {
                    self.hit(Kernel::aes_decrypt(B));
                    aes::decrypt_blocks(dw, blocks)
                }
            }
        }
    }

    /// [`ghash::mul`].
    #[inline]
    pub(crate) fn ghash_mul(self, x: &Element, y: &Element) -> Element {
        self.hit(Kernel::GhashMul);
        // SAFETY: the callee's `#[target_feature]` needs AES-NI, PCLMULQDQ and SSE4.1, present
        // because `self` exists: only `detect()`, which queries them, or `declared()` under a
        // cfg naming all three builds one.
        unsafe { ghash::mul(x, y) }
    }

    /// [`ghash::mul4`].
    #[cfg_attr(
        not(test),
        allow(dead_code, reason = "GHASH folds through `ghash_blocks`: only the tests call this")
    )]
    #[inline]
    pub(crate) fn ghash_mul4(self, x: &[Element; 4], y: &[Element; 4]) -> Element {
        self.hit(Kernel::GhashMul4);
        // SAFETY: the callee's `#[target_feature]` needs AES-NI, PCLMULQDQ and SSE4.1, present
        // because `self` exists: only `detect()`, which queries them, or `declared()` under a
        // cfg naming all three builds one.
        unsafe { ghash::mul4(x, y) }
    }

    /// [`gcm::encrypt8`].
    #[inline]
    pub(crate) fn gcm_encrypt8<const N: usize>(
        self,
        w: &[Block; N],
        nonce: &[u8; gcm::NONCE_LEN],
        first: u32,
        h: &[[Power; 4]; 2],
        y: &mut Element,
        groups: &mut [[Block; 8]],
    ) {
        self.hit_len(Kernel::GcmEncrypt8, groups.len());
        // SAFETY: the callee's `#[target_feature]` needs AES-NI, PCLMULQDQ and SSE4.1, present
        // because `self` exists: only `detect()`, which queries them, or `declared()` under a
        // cfg naming all three builds one. `w`, `nonce`, `h` and `y` are fixed-length arrays, and
        // `groups` is a slice of whole groups that the kernel walks by iterator.
        unsafe { gcm::encrypt8(w, nonce, first, h, y, groups) }
    }

    /// [`gcm::encrypt4`].
    #[inline]
    pub(crate) fn gcm_encrypt4<const N: usize>(
        self,
        w: &[Block; N],
        nonce: &[u8; gcm::NONCE_LEN],
        first: u32,
        h: &[Power; 4],
        y: &mut Element,
        groups: &mut [[Block; 4]],
    ) {
        self.hit_len(Kernel::GcmEncrypt4, groups.len());
        // SAFETY: the callee's `#[target_feature]` needs AES-NI, PCLMULQDQ and SSE4.1, present
        // because `self` exists: only `detect()`, which queries them, or `declared()` under a
        // cfg naming all three builds one. `w`, `nonce`, `h` and `y` are fixed-length arrays, and
        // `groups` is a slice of whole groups that the kernel walks by iterator.
        unsafe { gcm::encrypt4(w, nonce, first, h, y, groups) }
    }

    /// [`gcm::decrypt8`].
    #[inline]
    pub(crate) fn gcm_decrypt8<const N: usize>(
        self,
        w: &[Block; N],
        nonce: &[u8; gcm::NONCE_LEN],
        first: u32,
        h: &[[Power; 4]; 2],
        y: &mut Element,
        groups: &mut [[Block; 8]],
    ) {
        self.hit_len(Kernel::GcmDecrypt8, groups.len());
        // SAFETY: the callee's `#[target_feature]` needs AES-NI, PCLMULQDQ and SSE4.1, present
        // because `self` exists: only `detect()`, which queries them, or `declared()` under a
        // cfg naming all three builds one. `w`, `nonce`, `h` and `y` are fixed-length arrays, and
        // `groups` is a slice of whole groups that the kernel walks by iterator.
        unsafe { gcm::decrypt8(w, nonce, first, h, y, groups) }
    }

    /// [`gcm::decrypt4`].
    #[inline]
    pub(crate) fn gcm_decrypt4<const N: usize>(
        self,
        w: &[Block; N],
        nonce: &[u8; gcm::NONCE_LEN],
        first: u32,
        h: &[Power; 4],
        y: &mut Element,
        groups: &mut [[Block; 4]],
    ) {
        self.hit_len(Kernel::GcmDecrypt4, groups.len());
        // SAFETY: the callee's `#[target_feature]` needs AES-NI, PCLMULQDQ and SSE4.1, present
        // because `self` exists: only `detect()`, which queries them, or `declared()` under a
        // cfg naming all three builds one. `w`, `nonce`, `h` and `y` are fixed-length arrays, and
        // `groups` is a slice of whole groups that the kernel walks by iterator.
        unsafe { gcm::decrypt4(w, nonce, first, h, y, groups) }
    }

    /// [`gcm::encrypt_tail`]: GCM's encryption of one, two or three whole blocks with their GHASH
    /// fold under one reduction, for a streaming call's remainder after its groups.
    ///
    /// Other than one, two or three blocks does not compile.
    #[inline]
    pub(crate) fn gcm_encrypt_tail<const N: usize, const B: usize>(
        self,
        w: &[Block; N],
        nonce: &[u8; gcm::NONCE_LEN],
        first: u32,
        h: &[Power; 4],
        y: &mut Element,
        blocks: &mut [Block; B],
    ) {
        self.hit_len(Kernel::GcmEncryptTail, B);
        // SAFETY: the callee's `#[target_feature]` needs AES-NI, PCLMULQDQ and SSE4.1, present
        // because `self` exists: only `detect()`, which queries them, or `declared()` under a
        // cfg naming all three builds one. `w`, `nonce`, `h`, `y` and `blocks` are fixed-length
        // arrays.
        unsafe { gcm::encrypt_tail(w, nonce, first, h, y, blocks) }
    }

    /// [`gcm::decrypt_tail`]: GCM's decryption of one, two or three whole blocks with their GHASH
    /// fold under one reduction, for a streaming call's remainder after its groups.
    ///
    /// Other than one, two or three blocks does not compile.
    #[inline]
    pub(crate) fn gcm_decrypt_tail<const N: usize, const B: usize>(
        self,
        w: &[Block; N],
        nonce: &[u8; gcm::NONCE_LEN],
        first: u32,
        h: &[Power; 4],
        y: &mut Element,
        blocks: &mut [Block; B],
    ) {
        self.hit_len(Kernel::GcmDecryptTail, B);
        // SAFETY: the callee's `#[target_feature]` needs AES-NI, PCLMULQDQ and SSE4.1, present
        // because `self` exists: only `detect()`, which queries them, or `declared()` under a
        // cfg naming all three builds one. `w`, `nonce`, `h`, `y` and `blocks` are fixed-length
        // arrays.
        unsafe { gcm::decrypt_tail(w, nonce, first, h, y, blocks) }
    }

    /// GHASH over whole `blocks` from the state `y`, with no AES beside it (the AAD and GMAC):
    /// [`gcm::ghash_blocks`], four blocks to a reduction, or on a proof of the AVX-512 tier with
    /// `H` to `H^16` in `h`, the `avx512` module's form, sixteen. `h` is the key's powers of `H`,
    /// highest first, in rows of four.
    #[inline]
    pub(crate) fn ghash_blocks<const R: usize>(
        self,
        h: &[[Power; 4]; R],
        y: &mut Element,
        blocks: &[Block],
    ) {
        // SAFETY: the callee's `#[target_feature]` needs AES-NI, PCLMULQDQ and SSE4.1, present
        // because `self` exists: only `detect()`, which queries them, or `declared()` under a
        // cfg naming all three builds one. `avx512::ghash_blocks` needs its tier's features as
        // well and runs only for a `Tier::Avx512` proof, which `detect()` makes only when `CPUID`
        // and `XCR0` report them and `declared()` only under a cfg naming them. `h` and `y` are
        // fixed-length arrays, and `blocks` is a slice of whole blocks that the kernel walks in
        // fixed-length chunks.
        unsafe {
            match self.0 {
                #[cfg(bouncycastle_asm_wide)]
                Tier::Avx512 => {
                    let kernel = if R == 4 {
                        Kernel::Avx512GhashBlocks
                    } else {
                        Kernel::Avx512GhashBlocksLow
                    };
                    self.hit_len(kernel, blocks.len());
                    super::avx512::ghash_blocks(h, y, blocks)
                }
                _ => {
                    self.hit_len(Kernel::GhashBlocks, blocks.len());
                    gcm::ghash_blocks(h, y, blocks)
                }
            }
        }
    }

    /// CTR's keystream for the counter blocks `iv + first`, `iv + first + 1`, ... XORed into
    /// `blocks` in place, where `iv + j` is `iv` with `[j]` added into its last eight bytes,
    /// big-endian: [`ctr::ctr_xor`] on this tier, or its VAES or AVX-512 form. The caller keeps
    /// `first + blocks.len()` inside its counter field.
    #[inline]
    pub(crate) fn ctr_xor<const N: usize>(
        self,
        w: &[Block; N],
        iv: &Block,
        first: u64,
        blocks: &mut [Block],
    ) {
        // SAFETY: the callee's `#[target_feature]` needs AES-NI, PCLMULQDQ and SSE4.1, present
        // because `self` exists: only `detect()`, which queries them, or `declared()` under a
        // cfg naming all three builds one. The `wide` and `avx512` forms need their tier's
        // features as well and run only for a proof of that tier, which `detect()` makes only
        // when `CPUID` and `XCR0` report them and `declared()` only under a cfg naming them. `w`
        // and `iv` are fixed-length arrays, and `blocks` is a slice of whole blocks that the
        // kernel walks in fixed-length chunks.
        unsafe {
            match self.0 {
                #[cfg(bouncycastle_asm_wide)]
                Tier::Avx512 => {
                    self.hit_len(Kernel::Avx512CtrXor, blocks.len());
                    super::avx512::ctr_xor(w, iv, first, blocks)
                }
                #[cfg(bouncycastle_asm_wide)]
                Tier::Vaes => {
                    self.hit_len(Kernel::WideCtrXor, blocks.len());
                    super::wide::ctr_xor(w, iv, first, blocks)
                }
                Tier::Sse => {
                    self.hit_len(Kernel::CtrXor, blocks.len());
                    ctr::ctr_xor(w, iv, first, blocks)
                }
            }
        }
    }

    /// The sixteen-block GCM encryption loop: on a proof of the AVX-512 tier the `avx512`
    /// module's `encrypt16`, sixteen blocks to a group on ZMM registers; on any other,
    /// [`gcm::encrypt16`], the four-block loop over the same groups. `h` is `[[H^16, ..., H^13],
    /// ..., [H^4, H^3, H^2, H]]`.
    #[inline]
    pub(crate) fn gcm_encrypt16<const N: usize>(
        self,
        w: &[Block; N],
        nonce: &[u8; gcm::NONCE_LEN],
        first: u32,
        h: &[[Power; 4]; 4],
        y: &mut Element,
        groups: &mut [[Block; 16]],
    ) {
        // SAFETY: the callee's `#[target_feature]` needs AES-NI, PCLMULQDQ and SSE4.1, present
        // because `self` exists: only `detect()`, which queries them, or `declared()` under a
        // cfg naming all three builds one. `avx512::encrypt16` needs AVX2, VAES, VPCLMULQDQ and
        // AVX-512 F, BW and VL as well, with the YMM, opmask and ZMM state saved, and runs only
        // for a `Tier::Avx512` proof, which `detect()` makes only when `CPUID` and `XCR0` report
        // all of them and `declared()` only under a cfg naming them. `w`, `nonce`, `h` and `y`
        // are fixed-length arrays, and `groups` is a slice of whole groups that the kernel walks
        // by iterator.
        unsafe {
            match self.0 {
                #[cfg(bouncycastle_asm_wide)]
                Tier::Avx512 => {
                    self.hit_len(Kernel::Avx512Encrypt16, groups.len());
                    super::avx512::encrypt16(w, nonce, first, h, y, groups)
                }
                _ => {
                    self.hit_len(Kernel::GcmEncrypt16, groups.len());
                    gcm::encrypt16(w, nonce, first, h, y, groups)
                }
            }
        }
    }

    /// [`gcm_encrypt16`](Self::gcm_encrypt16) for decryption: `avx512::decrypt16` or
    /// [`gcm::decrypt16`].
    #[inline]
    pub(crate) fn gcm_decrypt16<const N: usize>(
        self,
        w: &[Block; N],
        nonce: &[u8; gcm::NONCE_LEN],
        first: u32,
        h: &[[Power; 4]; 4],
        y: &mut Element,
        groups: &mut [[Block; 16]],
    ) {
        // SAFETY: as `gcm_encrypt16`'s, for the decrypting kernels.
        unsafe {
            match self.0 {
                #[cfg(bouncycastle_asm_wide)]
                Tier::Avx512 => {
                    self.hit_len(Kernel::Avx512Decrypt16, groups.len());
                    super::avx512::decrypt16(w, nonce, first, h, y, groups)
                }
                _ => {
                    self.hit_len(Kernel::GcmDecrypt16, groups.len());
                    gcm::decrypt16(w, nonce, first, h, y, groups)
                }
            }
        }
    }

    /// [`gcm::encrypt8`]: on this back end the eight-block loop has one form.
    #[inline]
    pub(crate) fn gcm_encrypt8_interleaved<const N: usize>(
        self,
        w: &[Block; N],
        nonce: &[u8; gcm::NONCE_LEN],
        first: u32,
        h: &[[Power; 4]; 2],
        y: &mut Element,
        groups: &mut [[Block; 8]],
    ) {
        self.hit_len(Kernel::GcmEncrypt8, groups.len());
        // SAFETY: the callee's `#[target_feature]` needs AES-NI, PCLMULQDQ and SSE4.1, present
        // because `self` exists: only `detect()`, which queries them, or `declared()` under a
        // cfg naming all three builds one. `w`, `nonce`, `h` and `y` are fixed-length arrays, and
        // `groups` is a slice of whole groups that the kernel walks by iterator.
        unsafe { gcm::encrypt8(w, nonce, first, h, y, groups) }
    }

    /// [`gcm::decrypt8`]: on this back end the eight-block loop has one form.
    #[inline]
    pub(crate) fn gcm_decrypt8_interleaved<const N: usize>(
        self,
        w: &[Block; N],
        nonce: &[u8; gcm::NONCE_LEN],
        first: u32,
        h: &[[Power; 4]; 2],
        y: &mut Element,
        groups: &mut [[Block; 8]],
    ) {
        self.hit_len(Kernel::GcmDecrypt8, groups.len());
        // SAFETY: the callee's `#[target_feature]` needs AES-NI, PCLMULQDQ and SSE4.1, present
        // because `self` exists: only `detect()`, which queries them, or `declared()` under a
        // cfg naming all three builds one. `w`, `nonce`, `h` and `y` are fixed-length arrays, and
        // `groups` is a slice of whole groups that the kernel walks by iterator.
        unsafe { gcm::decrypt8(w, nonce, first, h, y, groups) }
    }
}

#[cfg(test)]
mod tests {
    //! Unit tests, because the parser is private and pure, with answers known from the SDM; the
    //! words are synthetic, one per class of CPU.

    use super::*;

    const BASE: u32 = leaf1::ECX_SSE3
        | leaf1::ECX_PCLMULQDQ
        | leaf1::ECX_SSSE3
        | leaf1::ECX_SSE41
        | leaf1::ECX_AES;
    const AVX_ECX: u32 = leaf1::ECX_SSE42 | leaf1::ECX_XSAVE | leaf1::ECX_OSXSAVE | leaf1::ECX_AVX;
    const AVX512_ECX: u32 = leaf1::ECX_FMA | leaf1::ECX_F16C;
    const EDX: u32 = leaf1::EDX_SSE2;
    const EBX7: u32 = leaf7::EBX_AVX2;
    const ECX7: u32 = leaf7::ECX_VAES;
    const YMM: u64 = xcr0::SSE | xcr0::AVX;

    #[test]
    fn leaf1_with_every_bit_gives_aes() {
        assert_eq!(features_from_cpuid(BASE, EDX, 0, 0, 0), AES);
        assert_eq!(features_from_cpuid(u32::MAX, u32::MAX, 0, 0, 0), AES);
    }

    #[test]
    fn leaf1_missing_any_bit_gives_nothing() {
        for bit in [
            leaf1::ECX_SSE3,
            leaf1::ECX_PCLMULQDQ,
            leaf1::ECX_SSSE3,
            leaf1::ECX_SSE41,
            leaf1::ECX_AES,
        ] {
            let ecx = (BASE | AVX_ECX | AVX512_ECX) & !bit;
            assert_eq!(features_from_cpuid(ecx, EDX, u32::MAX, u32::MAX, u64::MAX), 0, "{bit:#x}");
        }
        assert_eq!(features_from_cpuid(BASE, 0, u32::MAX, u32::MAX, u64::MAX), 0);
        assert_eq!(features_from_cpuid(0, 0, 0, 0, 0), 0);
    }

    const EBX7_512: u32 =
        leaf7::EBX_AVX2 | leaf7::EBX_AVX512F | leaf7::EBX_AVX512BW | leaf7::EBX_AVX512VL;
    const ECX7_512: u32 = leaf7::ECX_VAES | leaf7::ECX_VPCLMULQDQ;
    const ZMM: u64 = YMM | xcr0::OPMASK | xcr0::ZMM_HI256 | xcr0::HI16_ZMM;

    #[test]
    fn vaes_with_the_os_saving_ymm_gives_both() {
        let ecx = BASE | AVX_ECX;
        assert_eq!(features_from_cpuid(ecx, EDX, EBX7, ECX7, YMM), AES | VAES);
    }

    #[test]
    fn avx512_with_the_os_saving_zmm_gives_all_three() {
        let ecx = BASE | AVX_ECX | AVX512_ECX;
        assert_eq!(features_from_cpuid(ecx, EDX, EBX7_512, ECX7_512, ZMM), AES | VAES | AVX512);
        let all = AES | VAES | AVX512;
        assert_eq!(features_from_cpuid(u32::MAX, u32::MAX, u32::MAX, u32::MAX, u64::MAX), all);
    }

    #[test]
    fn avx512_without_the_os_or_cpu_support_gives_the_vaes_tier() {
        let ecx = BASE | AVX_ECX | AVX512_ECX;
        let vaes = AES | VAES;
        // A CPU, or a hypervisor's view of one, without FMA or F16C, which rustc enables in
        // the AVX-512 kernels with `avx512f`.
        for missing in [leaf1::ECX_FMA, leaf1::ECX_F16C] {
            assert_eq!(
                features_from_cpuid(ecx & !missing, EDX, EBX7_512, ECX7_512, ZMM),
                vaes,
                "{missing:#x}"
            );
        }
        // The operating system saves YMM but not the opmask or either part of the ZMM state.
        for missing in [xcr0::OPMASK, xcr0::ZMM_HI256, xcr0::HI16_ZMM] {
            let xcr = ZMM & !missing;
            assert_eq!(
                features_from_cpuid(ecx, EDX, EBX7_512, ECX7_512, xcr),
                vaes,
                "{missing:#x}"
            );
        }
        assert_eq!(features_from_cpuid(ecx, EDX, EBX7_512, ECX7_512, YMM), vaes);
        // A CPU missing any of F, BW, VL or VPCLMULQDQ.
        for missing in [leaf7::EBX_AVX512F, leaf7::EBX_AVX512BW, leaf7::EBX_AVX512VL] {
            let ebx = EBX7_512 & !missing;
            assert_eq!(features_from_cpuid(ecx, EDX, ebx, ECX7_512, ZMM), vaes, "{missing:#x}");
        }
        assert_eq!(features_from_cpuid(ecx, EDX, EBX7_512, ECX7, ZMM), vaes);
        // Without VAES there is neither wide tier, however much AVX-512 there is.
        assert_eq!(features_from_cpuid(ecx, EDX, EBX7_512, leaf7::ECX_VPCLMULQDQ, ZMM), AES);
        // Without the YMM state there is neither.
        assert_eq!(features_from_cpuid(ecx, EDX, EBX7_512, ECX7_512, ZMM & !xcr0::AVX), AES);
    }

    #[test]
    fn vaes_without_the_os_or_cpu_support_gives_the_narrow_tier() {
        let ecx = BASE | AVX_ECX;
        // The operating system saves XMM but not YMM, or nothing it reports.
        assert_eq!(features_from_cpuid(ecx, EDX, EBX7, ECX7, xcr0::SSE), AES);
        assert_eq!(features_from_cpuid(ecx, EDX, EBX7, ECX7, xcr0::AVX), AES);
        assert_eq!(features_from_cpuid(ecx, EDX, EBX7, ECX7, 0), AES);
        // `OSXSAVE` or `XSAVE` clear: `XCR0` cannot be trusted, whatever it says.
        assert_eq!(features_from_cpuid(ecx & !leaf1::ECX_OSXSAVE, EDX, EBX7, ECX7, YMM), AES);
        assert_eq!(features_from_cpuid(ecx & !leaf1::ECX_XSAVE, EDX, EBX7, ECX7, YMM), AES);
        // SSE4.2, AVX, AVX2 or VAES missing from the CPU.
        assert_eq!(features_from_cpuid(ecx & !leaf1::ECX_SSE42, EDX, EBX7, ECX7, YMM), AES);
        assert_eq!(features_from_cpuid(ecx & !leaf1::ECX_AVX, EDX, EBX7, ECX7, YMM), AES);
        assert_eq!(features_from_cpuid(ecx, EDX, 0, ECX7, YMM), AES);
        assert_eq!(features_from_cpuid(ecx, EDX, EBX7, 0, YMM), AES);
        assert_eq!(features_from_cpuid(ecx, EDX, !EBX7, !ECX7, u64::MAX), AES);
        assert_eq!(features_from_cpuid(ecx, EDX, !EBX7, u32::MAX, u64::MAX), AES);
        // VAES everywhere but no AES-NI: nothing.
        assert_eq!(features_from_cpuid(AVX_ECX, EDX, EBX7, ECX7, YMM), 0);
    }

    #[test]
    fn the_tier_comes_from_the_word_and_the_narrowest_is_sse() {
        assert_eq!(tier_of(0), Tier::Sse);
        assert_eq!(tier_of(AES), Tier::Sse);
        #[cfg(bouncycastle_asm_wide)]
        {
            assert_eq!(tier_of(AES | VAES), Tier::Vaes);
            assert_eq!(tier_of(AES | VAES | AVX512), Tier::Avx512);
            assert!(Tier::Sse < Tier::Vaes && Tier::Vaes < Tier::Avx512);
        }
        #[cfg(not(bouncycastle_asm_wide))]
        {
            assert_eq!(tier_of(AES | VAES), Tier::Sse);
            assert_eq!(tier_of(AES | VAES | AVX512), Tier::Sse);
        }
        if let Some(cx) = Aes::detect() {
            assert_eq!(cx.narrowest().0, Tier::Sse);
            assert!(cx.0 >= DECLARED_TIER);
        }
    }
}
