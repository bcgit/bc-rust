//! [`Aes`]: the proof that the CPU has the instructions, and the safe way into the
//! kernels.
//!
//! In a build that does not declare `aes`, [`Aes::detect`] reads a feature word that the
//! library works out itself, without the standard library: in `os`, the file for the target's
//! operating system makes one call to it and parses the answer into the word, and [`FEATURES`]
//! caches it.
//!
//! # What each proof requires
//!
//! A kernel's `#[target_feature]` attribute says what the compiler may emit; the proof's query
//! set says what the CPU is known to have. The query set must cover the attribute set, and may
//! be longer: the compiler's `aes` implies `PMULL`, but Linux reports `PMULL` as a bit of its
//! own, so the proof asks for it.
//!
//! | Proof | Kernel attribute | `declared()` | Linux, Android (`AT_HWCAP`) | macOS, iOS (`hw.optional.*`) | Windows (`PF_*`) | Bare metal (ID registers) |
//! |---|---|---|---|---|---|---|
//! | [`Aes`] | `aes,neon` | `target_feature = "aes"` | `ASIMD` 1, `AES` 3, `PMULL` 4 | `neon`, `arm.FEAT_AES`, `arm.FEAT_PMULL` | 19, 30 | `PFR0.AdvSIMD != 0b1111`, `ISAR0.AES >= 0b0010` |
//!
//! A later proof adds a row, a bit in the feature word and one line in each parser.
//!
//! # Audit of the `unsafe` sites
//!
//! Rows 11-13 are one per operating system, so a given build compiles eleven.
//!
//! | # | Site | Value reaching it | Preconditions | Guarantee | Pinned by |
//! |---|---|---|---|---|---|
//! | 1 | `V128::from_bytes`: `vld1q_u8` | `&[u8; 16]` | pointer valid for 16 bytes of reads; NEON | the type; the function's `#[target_feature]`, reached only through a proof | `tests/arm64_le_intrinsics_tests.rs` |
//! | 2 | `V128::to_bytes`: `vst1q_u8` | local `[u8; 16]` | pointer valid for 16 bytes of writes; NEON | the same | the same |
//! | 3 | `Aes::expand_128` | `&[u8; 16]`, `&mut RoundKeys128` | FEAT_AES, FEAT_PMULL, NEON | `self` exists: only `detect()`, which queries all three, or `declared()` under `cfg(target_feature = "aes")` builds one | `tests/aes_kernel_tests.rs`, FIPS 197 Appendix A |
//! | 4 | `Aes::expand_192` | `&[u8; 24]`, `&mut RoundKeys192` | the same | the same | Appendix A |
//! | 5 | `Aes::expand_256` | `&[u8; 32]`, `&mut RoundKeys256` | the same | the same | Appendix A |
//! | 6 | `Aes::equivalent_inverse_round_keys` | `&[Block; N]`, `&mut [Block; N]` | the same; `N` in {11, 13, 15} | the proof; a const assert on `N` | Appendix C |
//! | 7 | `Aes::encrypt_blocks` | `&[Block; N]`, `&mut [Block; B]` | the same; `B` in {1, 2, 4, 8} | the proof; const asserts on `N` and `B` | Appendices B and C, SP 800-38A F.1, the aes crate's agreement tests |
//! | 8 | `Aes::decrypt_blocks` | the same | the same | the same | the same |
//! | 9 | `Aes::ghash_mul` | two `&[u64; 2]` | FEAT_PMULL, NEON | the proof | `tests/ghash_kernel_tests.rs`, against Algorithm 1 |
//! | 10 | `Aes::ghash_mul4` | two `&[[u64; 2]; 4]` | the same | the proof | `tests/ghash_kernel_tests.rs`, against four `mul`s |
//! | 10a | `Aes::gcm_encrypt8`, `gcm_decrypt8` | `&[Block; N]`, `&[u8; 12]`, `&[[Power; 4]; 2]`, `&mut Element`, `&mut [[Block; 8]]` | FEAT_AES, FEAT_PMULL, NEON; `N` in {11, 13, 15} | the proof; a const assert on `N`; the groups are walked by iterator, never indexed | `tests/gcm_kernel_tests.rs`, against `encrypt_blocks` and `ghash_mul`; the symmetric crate's GCM agreement and vector tests |
//! | 10b | `Aes::gcm_encrypt4`, `gcm_decrypt4` | the same with `&[Power; 4]` and `&mut [[Block; 4]]` | the same | the same | the same |
//! | 10c | `Aes::gcm_encrypt8_interleaved`, `gcm_decrypt8_interleaved` | as 10a | as 10a | as 10a | `tests/gcm_kernel_tests.rs`, against `encrypt_blocks` and `ghash_mul` and against 10a; the symmetric crate's GCM agreement, split-input and vector tests |
//! | 10d | `Aes::ctr_xor` | `&[Block; N]`, `&[u8; 16]`, `u64`, `&mut [Block]` | FEAT_AES, FEAT_PMULL, NEON; `N` in {11, 13, 15} | the proof; a const assert on `N`; the blocks are walked in fixed-length chunks, never indexed | `tests/ctr_kernel_tests.rs`; the symmetric crate's CTR vector, seek and split-input tests |
//! | 10e | `Aes::ghash_blocks` | `&[[Power; 4]; R]`, `&mut Element`, `&[Block]` | the proof's features; `R` in {2, 4} | the proof; a const assert on `R`; the blocks are walked in fixed-length chunks, never indexed | `tests/ghash_kernel_tests.rs` against `ghash_mul` one block at a time; the symmetric crate's GMAC and long-AAD split-input tests and the GCM/GMAC vector suites |
//! | 10f | `Aes::gcm_encrypt_tail`, `gcm_decrypt_tail` | `&[Block; N]`, `&[u8; 12]`, `&[Power; 4]`, `&mut Element`, `&mut [Block; B]` | the proof's features; `N` in {11, 13, 15}; `B` in {1, 2, 3} | the proof; const asserts on `N` and `B` | `tests/gcm_kernel_tests.rs` against `encrypt_blocks` and `ghash_mul`, across the 2^32 wrap; the symmetric crate's GCM split-input and agreement tests |
//! | 11 | `os/linux.rs`'s `ffi`, Linux and Android: `getauxval` twice | the named constants `AT_HWCAP`, `AT_HWCAP2` | the symbol is in the C library the target links | integers in and out; glibc >= 2.16, musl and bionic have it | `tests/arm64_le_detect_matches_std.rs`; the parser tests |
//! | 12 | `os/macos.rs`'s `ffi`, macOS and iOS: `sysctlbyname` | a `c"..."` literal, a local `i32`, `len = size_of::<i32>()` | NUL-terminated name; buffer valid for `len` bytes | the literal; the typed local; accepted only if `rc == 0 && len == 4` | `os/macos.rs`'s unit test of a known and an unknown name; `tests/arm64_le_detect_matches_std.rs`; the parser tests |
//! | 13 | `os/windows.rs`'s `ffi`, Windows: `IsProcessorFeaturePresent` | a `PfFeature` | the symbol is in kernel32 | `#[link(name = "kernel32")]`; the enum holds only constants from `winnt.h` | `tests/arm64_le_detect_matches_std.rs` on Windows; the parser tests |

#![allow(unsafe_code)]

// A build that declares `aes` proves `Aes` at compile time and never probes; the detector stays
// compiled so that build type-checks its back end and runs the parser tests.
#[cfg_attr(
    target_feature = "aes",
    allow(dead_code, unused_imports, reason = "a declared build never probes")
)]
mod os;

use super::aes;
use super::ctr;
use super::gcm;
use super::ghash;
use crate::asm::cache::FeatureCache;
use crate::asm::{Block, Element, Power, RoundKeys128, RoundKeys192, RoundKeys256};

/// The CPU's feature word, probed on the first [`Aes::detect`] and cached.
#[cfg_attr(target_feature = "aes", allow(dead_code, reason = "a declared build never probes"))]
static FEATURES: FeatureCache = FeatureCache::new();

/// Proof that the CPU running this code has `FEAT_AES`, `FEAT_PMULL` and NEON.
///
/// A value exists only if [`detect`](Self::detect) found the instructions or the build declared
/// them, so holding one is what makes the `#[target_feature]` kernels in [`aes`] and [`ghash`]
/// safe to call; its methods are those kernels. It is zero-sized and `Copy`: check once and
/// keep it beside the data it will be used on.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Aes(());

impl Aes {
    /// `Some` if the CPU has the instructions.
    ///
    /// When the build declares them (`target_feature = "aes"`) this is always `Some` and costs
    /// nothing. Otherwise it asks the operating system on the first call and caches the answer;
    /// on an operating system the library cannot ask, it is `None`.
    #[inline]
    pub(crate) fn detect() -> Option<Self> {
        #[cfg(target_feature = "aes")]
        return Some(Self(()));
        #[cfg(not(target_feature = "aes"))]
        return (FEATURES.get(os::probe) & os::AES != 0).then_some(Self(()));
    }

    /// The proof, without a check: the build declares the instructions, so every CPU it may run
    /// on has them.
    #[cfg(target_feature = "aes")]
    #[inline]
    pub(crate) const fn declared() -> Self {
        Self(())
    }

    /// This proof, once: this back end has one set of kernels. The x86-64 proof has the method
    /// too, where it gives one proof for each of its tiers.
    pub(crate) fn each_tier(self) -> impl Iterator<Item = Self> {
        core::iter::once(self)
    }

    /// [`aes::expand_128`].
    ///
    /// A key of any other length does not compile.
    #[inline]
    pub(crate) fn expand_128(self, key: &[u8; 16], w: &mut RoundKeys128) {
        // SAFETY: the callee's `#[target_feature]` needs FEAT_AES, FEAT_PMULL and NEON, present
        // because `self` exists: only `detect()`, which queries them, or `declared()` under
        // `cfg(target_feature = "aes")` builds one.
        unsafe { aes::expand_128(key, w) }
    }

    /// [`aes::expand_192`].
    #[inline]
    pub(crate) fn expand_192(self, key: &[u8; 24], w: &mut RoundKeys192) {
        // SAFETY: the callee's `#[target_feature]` needs FEAT_AES, FEAT_PMULL and NEON, present
        // because `self` exists: only `detect()`, which queries them, or `declared()` under
        // `cfg(target_feature = "aes")` builds one.
        unsafe { aes::expand_192(key, w) }
    }

    /// [`aes::expand_256`].
    #[inline]
    pub(crate) fn expand_256(self, key: &[u8; 32], w: &mut RoundKeys256) {
        // SAFETY: the callee's `#[target_feature]` needs FEAT_AES, FEAT_PMULL and NEON, present
        // because `self` exists: only `detect()`, which queries them, or `declared()` under
        // `cfg(target_feature = "aes")` builds one.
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
        // SAFETY: the callee's `#[target_feature]` needs FEAT_AES, FEAT_PMULL and NEON, present
        // because `self` exists: only `detect()`, which queries them, or `declared()` under
        // `cfg(target_feature = "aes")` builds one.
        unsafe { aes::equivalent_inverse_round_keys(w, dw) }
    }

    /// [`aes::encrypt_blocks`].
    ///
    /// Other than one, two, four, eight or sixteen blocks does not compile.
    #[inline]
    pub(crate) fn encrypt_blocks<const N: usize, const B: usize>(
        self,
        w: &[Block; N],
        blocks: &mut [Block; B],
    ) {
        // SAFETY: the callee's `#[target_feature]` needs FEAT_AES, FEAT_PMULL and NEON, present
        // because `self` exists: only `detect()`, which queries them, or `declared()` under
        // `cfg(target_feature = "aes")` builds one. Sixteen blocks go as two eight-block calls,
        // the widest this back end runs at once.
        unsafe {
            if B == 16 {
                for eight in blocks.as_chunks_mut::<8>().0 {
                    aes::encrypt_blocks(w, eight);
                }
            } else {
                aes::encrypt_blocks(w, blocks);
            }
        }
    }

    /// [`aes::decrypt_blocks`].
    #[inline]
    pub(crate) fn decrypt_blocks<const N: usize, const B: usize>(
        self,
        dw: &[Block; N],
        blocks: &mut [Block; B],
    ) {
        // SAFETY: the callee's `#[target_feature]` needs FEAT_AES, FEAT_PMULL and NEON, present
        // because `self` exists: only `detect()`, which queries them, or `declared()` under
        // `cfg(target_feature = "aes")` builds one. Sixteen blocks go as two eight-block calls,
        // the widest this back end runs at once.
        unsafe {
            if B == 16 {
                for eight in blocks.as_chunks_mut::<8>().0 {
                    aes::decrypt_blocks(dw, eight);
                }
            } else {
                aes::decrypt_blocks(dw, blocks);
            }
        }
    }

    /// [`ghash::mul`].
    #[inline]
    pub(crate) fn ghash_mul(self, x: &Element, y: &Element) -> Element {
        // SAFETY: the callee's `#[target_feature]` needs FEAT_AES, FEAT_PMULL and NEON, present
        // because `self` exists: only `detect()`, which queries them, or `declared()` under
        // `cfg(target_feature = "aes")` builds one.
        unsafe { ghash::mul(x, y) }
    }

    /// [`ghash::mul4`].
    #[cfg_attr(
        not(test),
        allow(dead_code, reason = "GHASH folds through `ghash_blocks`: only the tests call this")
    )]
    #[inline]
    pub(crate) fn ghash_mul4(self, x: &[Element; 4], y: &[Element; 4]) -> Element {
        // SAFETY: the callee's `#[target_feature]` needs FEAT_AES, FEAT_PMULL and NEON, present
        // because `self` exists: only `detect()`, which queries them, or `declared()` under
        // `cfg(target_feature = "aes")` builds one.
        unsafe { ghash::mul4(x, y) }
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
        // SAFETY: the callee's `#[target_feature]` needs FEAT_AES, FEAT_PMULL and NEON, present
        // because `self` exists: only `detect()`, which queries them, or `declared()` under
        // `cfg(target_feature = "aes")` builds one. `w`, `nonce`, `h`, `y` and `blocks` are
        // fixed-length arrays.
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
        // SAFETY: the callee's `#[target_feature]` needs FEAT_AES, FEAT_PMULL and NEON, present
        // because `self` exists: only `detect()`, which queries them, or `declared()` under
        // `cfg(target_feature = "aes")` builds one. `w`, `nonce`, `h`, `y` and `blocks` are
        // fixed-length arrays.
        unsafe { gcm::decrypt_tail(w, nonce, first, h, y, blocks) }
    }

    /// GHASH over whole `blocks` from the state `y`, with no AES beside it (the AAD and GMAC):
    /// [`gcm::ghash_blocks`], eight blocks to a reduction. `h` is the key's powers of `H`, highest
    /// first, in rows of four.
    #[inline]
    pub(crate) fn ghash_blocks<const R: usize>(
        self,
        h: &[[Power; 4]; R],
        y: &mut Element,
        blocks: &[Block],
    ) {
        // SAFETY: the callee's `#[target_feature]` needs FEAT_AES, FEAT_PMULL and NEON, present
        // because `self` exists: only `detect()`, which queries them, or `declared()` under
        // `cfg(target_feature = "aes")` builds one. `h` and `y` are fixed-length arrays, and
        // `blocks` is a slice of whole blocks that the kernel walks in fixed-length chunks.
        unsafe { gcm::ghash_blocks(h, y, blocks) }
    }

    /// CTR's keystream for the counter blocks `iv + first`, `iv + first + 1`, ... XORed into
    /// `blocks` in place, where `iv + j` is `iv` with `[j]` added into its last eight bytes,
    /// big-endian: [`ctr::ctr_xor`]. The caller keeps `first + blocks.len()` inside its counter
    /// field.
    #[inline]
    pub(crate) fn ctr_xor<const N: usize>(
        self,
        w: &[Block; N],
        iv: &Block,
        first: u64,
        blocks: &mut [Block],
    ) {
        // SAFETY: the callee's `#[target_feature]` needs FEAT_AES, FEAT_PMULL and NEON, present
        // because `self` exists: only `detect()`, which queries them, or `declared()` under
        // `cfg(target_feature = "aes")` builds one. `w` and `iv` are fixed-length arrays, and
        // `blocks` is a slice of whole blocks that the kernel walks in fixed-length chunks.
        unsafe { ctr::ctr_xor(w, iv, first, blocks) }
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
        // SAFETY: the callee's `#[target_feature]` needs FEAT_AES, FEAT_PMULL and NEON, present
        // because `self` exists: only `detect()`, which queries them, or `declared()` under
        // `cfg(target_feature = "aes")` builds one. `w`, `nonce`, `h` and `y` are fixed-length
        // arrays, and `groups` is a slice of whole groups that the kernel walks by iterator.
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
        // SAFETY: the callee's `#[target_feature]` needs FEAT_AES, FEAT_PMULL and NEON, present
        // because `self` exists: only `detect()`, which queries them, or `declared()` under
        // `cfg(target_feature = "aes")` builds one. `w`, `nonce`, `h` and `y` are fixed-length
        // arrays, and `groups` is a slice of whole groups that the kernel walks by iterator.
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
        // SAFETY: the callee's `#[target_feature]` needs FEAT_AES, FEAT_PMULL and NEON, present
        // because `self` exists: only `detect()`, which queries them, or `declared()` under
        // `cfg(target_feature = "aes")` builds one. `w`, `nonce`, `h` and `y` are fixed-length
        // arrays, and `groups` is a slice of whole groups that the kernel walks by iterator.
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
        // SAFETY: the callee's `#[target_feature]` needs FEAT_AES, FEAT_PMULL and NEON, present
        // because `self` exists: only `detect()`, which queries them, or `declared()` under
        // `cfg(target_feature = "aes")` builds one. `w`, `nonce`, `h` and `y` are fixed-length
        // arrays, and `groups` is a slice of whole groups that the kernel walks by iterator.
        unsafe { gcm::decrypt4(w, nonce, first, h, y, groups) }
    }

    /// [`gcm::encrypt8_interleaved`].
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
        // SAFETY: the callee's `#[target_feature]` needs FEAT_AES, FEAT_PMULL and NEON, present
        // because `self` exists: only `detect()`, which queries them, or `declared()` under
        // `cfg(target_feature = "aes")` builds one. `w`, `nonce`, `h` and `y` are fixed-length
        // arrays, and `groups` is a slice of whole groups that the kernel walks by iterator.
        unsafe { gcm::encrypt8_interleaved(w, nonce, first, h, y, groups) }
    }

    /// [`gcm::decrypt8_interleaved`].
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
        // SAFETY: the callee's `#[target_feature]` needs FEAT_AES, FEAT_PMULL and NEON, present
        // because `self` exists: only `detect()`, which queries them, or `declared()` under
        // `cfg(target_feature = "aes")` builds one. `w`, `nonce`, `h` and `y` are fixed-length
        // arrays, and `groups` is a slice of whole groups that the kernel walks by iterator.
        unsafe { gcm::decrypt8_interleaved(w, nonce, first, h, y, groups) }
    }
}
