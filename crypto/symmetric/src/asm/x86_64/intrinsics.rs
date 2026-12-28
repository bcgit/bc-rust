//! Wrappers over the SSE, AES-NI and `PCLMULQDQ` intrinsics the kernels use.
//!
//! Every method of [`V128`] is a one-line wrapper around one intrinsic from
//! [`core::arch::x86_64`], declared `#[target_feature(enable = "aes,pclmulqdq,sse4.1")]` like
//! the kernels. Inside such a function the compiler accepts the intrinsic calls as safe, and in
//! exchange calling one from code without the attribute is `unsafe`. [`super::Aes`] is the one
//! place that precondition is discharged.
//!
//! # SAFETY
//!
//! The only `unsafe` here is in [`V128::from_bytes`] and [`V128::to_bytes`], because the
//! load/store intrinsics take a raw pointer. Each pointer is derived from a `&[u8; 16]` /
//! `&mut [u8; 16]` and so is valid for exactly sixteen bytes; both are the unaligned forms.

#![allow(unsafe_code)]

use core::arch::x86_64::{
    __m128i, _mm_add_epi64, _mm_aesdec_si128, _mm_aesdeclast_si128, _mm_aesenc_si128,
    _mm_aesenclast_si128, _mm_aesimc_si128, _mm_clmulepi64_si128, _mm_cvtsi128_si32,
    _mm_extract_epi64, _mm_insert_epi32, _mm_loadu_si128, _mm_or_si128, _mm_set_epi8,
    _mm_set_epi64x, _mm_set1_epi32, _mm_setzero_si128, _mm_shuffle_epi8, _mm_slli_epi32,
    _mm_slli_si128, _mm_srli_epi32, _mm_srli_si128, _mm_storeu_si128, _mm_xor_si128,
};

/// One 128-bit XMM register, viewed as sixteen bytes in memory order.
///
/// Byte 0 is the lowest address, 32-bit lane `i` is bytes `4i..4i+4` read little-endian, and
/// 64-bit lane `i` is bytes `8i..8i+8`. Which view a method takes is in its name.
///
/// Deliberately neither `Debug` nor `PartialEq`: a value is usually key material or GHASH
/// state, and the kernels compare nothing. Tests go through [`V128::to_bytes`].
#[derive(Clone, Copy)]
#[repr(transparent)]
pub(crate) struct V128(__m128i);

impl V128 {
    /// Loads sixteen bytes.
    ///
    /// # Safety
    ///
    /// Callable only from a kernel with the same `#[target_feature]`, reached through an
    /// [`Aes`](super::Aes) proof, whose existence is the precondition.
    #[target_feature(enable = "aes,pclmulqdq,sse4.1")]
    #[inline]
    pub(crate) fn from_bytes(bytes: &[u8; 16]) -> V128 {
        // SAFETY: `bytes` is a `&[u8; 16]`, valid for sixteen bytes of reads; `loadu` has no
        // alignment requirement.
        V128(unsafe { _mm_loadu_si128(bytes.as_ptr().cast()) })
    }

    /// Stores the sixteen bytes.
    ///
    /// # Safety
    ///
    /// Callable only from a kernel with the same `#[target_feature]`, reached through an
    /// [`Aes`](super::Aes) proof, whose existence is the precondition.
    #[target_feature(enable = "aes,pclmulqdq,sse4.1")]
    #[inline]
    pub(crate) fn to_bytes(self) -> [u8; 16] {
        let mut out = [0u8; 16];
        // SAFETY: `out` is a `[u8; 16]`, valid for sixteen bytes of writes; `storeu` has no
        // alignment requirement.
        unsafe { _mm_storeu_si128(out.as_mut_ptr().cast(), self.0) };
        out
    }

    /// The register, for the YMM wrappers in [`super::wide`], which join two.
    #[cfg(bouncycastle_asm_wide)]
    #[inline]
    pub(in crate::asm::x86_64) const fn raw(self) -> __m128i {
        self.0
    }

    /// A register from the YMM wrappers in [`super::wide`].
    #[cfg(bouncycastle_asm_wide)]
    #[inline]
    pub(in crate::asm::x86_64) const fn from_raw(raw: __m128i) -> V128 {
        V128(raw)
    }

    /// All zero.
    ///
    /// # Safety
    ///
    /// Callable only from a kernel with the same `#[target_feature]`, reached through an
    /// [`Aes`](super::Aes) proof, whose existence is the precondition.
    #[target_feature(enable = "aes,pclmulqdq,sse4.1")]
    #[inline]
    pub(crate) fn zero() -> V128 {
        V128(_mm_setzero_si128())
    }

    /// The same 32-bit word in all four lanes; its four bytes appear in memory order in each.
    ///
    /// # Safety
    ///
    /// Callable only from a kernel with the same `#[target_feature]`, reached through an
    /// [`Aes`](super::Aes) proof, whose existence is the precondition.
    #[target_feature(enable = "aes,pclmulqdq,sse4.1")]
    #[inline]
    pub(crate) fn splat_u32(word: u32) -> V128 {
        V128(_mm_set1_epi32(word as i32))
    }

    /// 32-bit lane 0.
    ///
    /// # Safety
    ///
    /// Callable only from a kernel with the same `#[target_feature]`, reached through an
    /// [`Aes`](super::Aes) proof, whose existence is the precondition.
    #[target_feature(enable = "aes,pclmulqdq,sse4.1")]
    #[inline]
    pub(crate) fn lane0_u32(self) -> u32 {
        _mm_cvtsi128_si32(self.0) as u32
    }

    /// `self` with 32-bit lane 3 (bytes 12..16) replaced by `word`.
    ///
    /// # Safety
    ///
    /// Callable only from a kernel with the same `#[target_feature]`, reached through an
    /// [`Aes`](super::Aes) proof, whose existence is the precondition.
    #[target_feature(enable = "aes,pclmulqdq,sse4.1")]
    #[inline]
    pub(crate) fn with_lane3_u32(self, word: u32) -> V128 {
        V128(_mm_insert_epi32::<3>(self.0, word as i32))
    }

    /// 64-bit lanes `lo` (bytes 0..8) and `hi` (bytes 8..16).
    ///
    /// # Safety
    ///
    /// Callable only from a kernel with the same `#[target_feature]`, reached through an
    /// [`Aes`](super::Aes) proof, whose existence is the precondition.
    #[target_feature(enable = "aes,pclmulqdq,sse4.1")]
    #[inline]
    pub(crate) fn from_u64x2(lo: u64, hi: u64) -> V128 {
        V128(_mm_set_epi64x(hi as i64, lo as i64))
    }

    /// 64-bit lane `L`, 0 or 1.
    ///
    /// # Safety
    ///
    /// Callable only from a kernel with the same `#[target_feature]`, reached through an
    /// [`Aes`](super::Aes) proof, whose existence is the precondition.
    #[target_feature(enable = "aes,pclmulqdq,sse4.1")]
    #[inline]
    pub(crate) fn lane_u64<const L: i32>(self) -> u64 {
        _mm_extract_epi64::<L>(self.0) as u64
    }

    /// Each 64-bit lane plus the same lane of `other`, modulo `2^64` (`PADDQ`).
    ///
    /// # Safety
    ///
    /// Callable only from a kernel with the same `#[target_feature]`, reached through an
    /// [`Aes`](super::Aes) proof, whose existence is the precondition.
    #[target_feature(enable = "aes,pclmulqdq,sse4.1")]
    #[inline]
    pub(crate) fn add_u64(self, other: V128) -> V128 {
        V128(_mm_add_epi64(self.0, other.0))
    }

    /// Bitwise XOR.
    ///
    /// # Safety
    ///
    /// Callable only from a kernel with the same `#[target_feature]`, reached through an
    /// [`Aes`](super::Aes) proof, whose existence is the precondition.
    #[target_feature(enable = "aes,pclmulqdq,sse4.1")]
    #[inline]
    pub(crate) fn xor(self, other: V128) -> V128 {
        V128(_mm_xor_si128(self.0, other.0))
    }

    /// Bitwise OR.
    ///
    /// # Safety
    ///
    /// Callable only from a kernel with the same `#[target_feature]`, reached through an
    /// [`Aes`](super::Aes) proof, whose existence is the precondition.
    #[target_feature(enable = "aes,pclmulqdq,sse4.1")]
    #[inline]
    pub(crate) fn or(self, other: V128) -> V128 {
        V128(_mm_or_si128(self.0, other.0))
    }

    /// `AESENC`: one full AES round, `MIXCOLUMNS(SHIFTROWS(SUBBYTES(self))) XOR round_key` in
    /// FIPS 197's terms (Sec 5.1.1-5.1.4).
    ///
    /// # Safety
    ///
    /// Callable only from a kernel with the same `#[target_feature]`, reached through an
    /// [`Aes`](super::Aes) proof, whose existence is the precondition.
    #[target_feature(enable = "aes,pclmulqdq,sse4.1")]
    #[inline]
    pub(crate) fn aesenc(self, round_key: V128) -> V128 {
        V128(_mm_aesenc_si128(self.0, round_key.0))
    }

    /// `AESENCLAST`: the last round, `SHIFTROWS(SUBBYTES(self)) XOR round_key`.
    ///
    /// # Safety
    ///
    /// Callable only from a kernel with the same `#[target_feature]`, reached through an
    /// [`Aes`](super::Aes) proof, whose existence is the precondition.
    #[target_feature(enable = "aes,pclmulqdq,sse4.1")]
    #[inline]
    pub(crate) fn aesenclast(self, round_key: V128) -> V128 {
        V128(_mm_aesenclast_si128(self.0, round_key.0))
    }

    /// `AESDEC`: one round of the equivalent inverse cipher,
    /// `INVMIXCOLUMNS(INVSUBBYTES(INVSHIFTROWS(self))) XOR round_key` (FIPS 197 Sec 5.3.5).
    ///
    /// # Safety
    ///
    /// Callable only from a kernel with the same `#[target_feature]`, reached through an
    /// [`Aes`](super::Aes) proof, whose existence is the precondition.
    #[target_feature(enable = "aes,pclmulqdq,sse4.1")]
    #[inline]
    pub(crate) fn aesdec(self, round_key: V128) -> V128 {
        V128(_mm_aesdec_si128(self.0, round_key.0))
    }

    /// `AESDECLAST`: `INVSUBBYTES(INVSHIFTROWS(self)) XOR round_key`.
    ///
    /// # Safety
    ///
    /// Callable only from a kernel with the same `#[target_feature]`, reached through an
    /// [`Aes`](super::Aes) proof, whose existence is the precondition.
    #[target_feature(enable = "aes,pclmulqdq,sse4.1")]
    #[inline]
    pub(crate) fn aesdeclast(self, round_key: V128) -> V128 {
        V128(_mm_aesdeclast_si128(self.0, round_key.0))
    }

    /// `AESIMC`: `INVMIXCOLUMNS(self)` (FIPS 197 Sec 5.3.3).
    ///
    /// # Safety
    ///
    /// Callable only from a kernel with the same `#[target_feature]`, reached through an
    /// [`Aes`](super::Aes) proof, whose existence is the precondition.
    #[target_feature(enable = "aes,pclmulqdq,sse4.1")]
    #[inline]
    pub(crate) fn aesimc(self) -> V128 {
        V128(_mm_aesimc_si128(self.0))
    }

    /// `PCLMULQDQ`: the carry-less product of one 64-bit lane of `self` and one of `other`, as
    /// 128 bits. Bit 0 of `IMM` picks `self`'s lane and bit 4 `other`'s: `0x00` low by low,
    /// `0x11` high by high, `0x01` high of `self` by low of `other`, `0x10` the reverse.
    ///
    /// # Safety
    ///
    /// Callable only from a kernel with the same `#[target_feature]`, reached through an
    /// [`Aes`](super::Aes) proof, whose existence is the precondition.
    #[target_feature(enable = "aes,pclmulqdq,sse4.1")]
    #[inline]
    pub(crate) fn clmul<const IMM: i32>(self, other: V128) -> V128 {
        V128(_mm_clmulepi64_si128::<IMM>(self.0, other.0))
    }

    /// Each 32-bit lane shifted left by `N` bits.
    ///
    /// # Safety
    ///
    /// Callable only from a kernel with the same `#[target_feature]`, reached through an
    /// [`Aes`](super::Aes) proof, whose existence is the precondition.
    #[target_feature(enable = "aes,pclmulqdq,sse4.1")]
    #[inline]
    pub(crate) fn shl32<const N: i32>(self) -> V128 {
        V128(_mm_slli_epi32::<N>(self.0))
    }

    /// Each 32-bit lane shifted right by `N` bits.
    ///
    /// # Safety
    ///
    /// Callable only from a kernel with the same `#[target_feature]`, reached through an
    /// [`Aes`](super::Aes) proof, whose existence is the precondition.
    #[target_feature(enable = "aes,pclmulqdq,sse4.1")]
    #[inline]
    pub(crate) fn shr32<const N: i32>(self) -> V128 {
        V128(_mm_srli_epi32::<N>(self.0))
    }

    /// The whole register shifted left by `N` bytes, towards the high end (`PSLLDQ`).
    ///
    /// # Safety
    ///
    /// Callable only from a kernel with the same `#[target_feature]`, reached through an
    /// [`Aes`](super::Aes) proof, whose existence is the precondition.
    #[target_feature(enable = "aes,pclmulqdq,sse4.1")]
    #[inline]
    pub(crate) fn shl_bytes<const N: i32>(self) -> V128 {
        V128(_mm_slli_si128::<N>(self.0))
    }

    /// The whole register shifted right by `N` bytes, towards the low end (`PSRLDQ`).
    ///
    /// # Safety
    ///
    /// Callable only from a kernel with the same `#[target_feature]`, reached through an
    /// [`Aes`](super::Aes) proof, whose existence is the precondition.
    #[target_feature(enable = "aes,pclmulqdq,sse4.1")]
    #[inline]
    pub(crate) fn shr_bytes<const N: i32>(self) -> V128 {
        V128(_mm_srli_si128::<N>(self.0))
    }

    /// The sixteen bytes in reverse order (`PSHUFB` with bc-fips's `BSWAP_MASK`).
    ///
    /// # Safety
    ///
    /// Callable only from a kernel with the same `#[target_feature]`, reached through an
    /// [`Aes`](super::Aes) proof, whose existence is the precondition.
    #[target_feature(enable = "aes,pclmulqdq,sse4.1")]
    #[inline]
    pub(crate) fn reverse_bytes(self) -> V128 {
        let mask = _mm_set_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
        V128(_mm_shuffle_epi8(self.0, mask))
    }
}
