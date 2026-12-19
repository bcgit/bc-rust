//! The supporting functions of Section 7 that both FrodoKEM modules use: 𝑆𝑎𝑚𝑝𝑙𝑒 and
//! 𝑆𝑎𝑚𝑝𝑙𝑒𝑀𝑎𝑡𝑟𝑖𝑥 over a squeezed stream (Sections 7.5 and 7.6), 𝐸𝑛𝑐𝑜𝑑𝑒 and 𝐷𝑒𝑐𝑜𝑑𝑒 (Section 7.3),
//! coefficient access to packed matrices (Section 7.4) and the row generator of A (Section 7.7).

use crate::frodokem_common::matrix_gen::MatrixGenerator;
use crate::frodokem_common::params::FrodoKEMParams;
use crate::frodokem_common::{D, NBAR, SEED_A_LEN};
use bouncycastle_core::traits::XOFSqueezer;
use bouncycastle_utils::ct::value_barrier;
use bouncycastle_utils::secret::Secret;
use core::marker::PhantomData;

/// How many samples of 𝑟 are squeezed at a time.
const NOISE_CHUNK: usize = 64;

/// The stream (𝑟(0), 𝑟(1), …) of Section 8.1 step 4 or Section 8.2 step 4, read as it is sampled
/// rather than held: 𝑆𝑎𝑚𝑝𝑙𝑒𝑀𝑎𝑡𝑟𝑖𝑥 takes its strings in order, so each matrix is sampled from
/// where the last one stopped, against the 𝑇𝜒 of the parameter set `P`. The squeezed bytes are
/// secret and held in a `Secret`.
///
/// `S` is the borrowed squeezer `finish_squeezer` lends out, a reference to a sponge the caller
/// declared, never a sponge by value: see the rule in the module docs of `frodokem_common`.
pub(crate) struct NoiseSampler<P: FrodoKEMParams, S: XOFSqueezer> {
    squeezer: S,
    buf: Secret<[u8; 2 * NOISE_CHUNK]>,
    pos: usize,
    params: PhantomData<P>,
}

impl<P: FrodoKEMParams, S: XOFSqueezer> NoiseSampler<P, S> {
    pub(crate) fn new(squeezer: S) -> Self {
        Self { squeezer, buf: Secret::new(), pos: 2 * NOISE_CHUNK, params: PhantomData }
    }

    /// 𝑆𝑎𝑚𝑝𝑙𝑒(𝑟(𝑖)) for the next 𝑟(𝑖) of the stream.
    pub(crate) fn next(&mut self) -> i16 {
        // Branches on the position in the stream, which is public.
        if self.pos == 2 * NOISE_CHUNK {
            self.squeezer.do_output_out(&mut *self.buf);
            self.pos = 0;
        }
        // Each 𝑟(𝑖) is 16 bits in the little-endian byte order (Section 7.1).
        // `pos` is even and below 2·NOISE_CHUNK = 128, the buffer's length: it starts at that
        // length, is reset to 0 there, and only ever advances by 2. So `pos + 1` < 128 and
        // `pos + 2` ≤ 128.
        #[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
        let (r, next_pos) =
            (u16::from_le_bytes([self.buf[self.pos], self.buf[self.pos + 1]]), self.pos + 2);
        self.pos = next_pos;
        sample(r, P::T_chi)
    }

    /// 𝑆𝑎𝑚𝑝𝑙𝑒𝑀𝑎𝑡𝑟𝑖𝑥 (Section 7.6) into `out`, row by row: E𝑖,𝑗 ← 𝑆𝑎𝑚𝑝𝑙𝑒(𝑟(𝑖∙𝑛2+𝑗)).
    pub(crate) fn sample_out(&mut self, out: &mut [i16]) {
        for e in out.iter_mut() {
            *e = self.next();
        }
    }

    /// Steps over the next `count` strings of the stream, as a re-derivation that must resume
    /// where an earlier pass over the same stream stopped. Sampling them costs no more than
    /// squeezing them, and keeps the reads of the buffer in one place.
    pub(crate) fn skip(&mut self, count: usize) {
        for _ in 0..count {
            self.next();
        }
    }

    /// 𝑆𝑎𝑚𝑝𝑙𝑒𝑀𝑎𝑡𝑟𝑖𝑥 into `i8` coefficients: the same samples, each in [−𝑑, 𝑑] (Section 7.5),
    /// so none is narrowed.
    pub(crate) fn sample_i8_out(&mut self, out: &mut [i8]) {
        // 𝑑 = |𝑇𝜒| − 1 bounds every sample, so it fits an `i8` exactly when this holds; checked
        // when the parameter set is compiled, and not per sample, which would be a branch on
        // secret data in a build with debug assertions.
        const { assert!(P::T_chi.len() - 1 <= i8::MAX as usize) };
        for e in out.iter_mut() {
            // A sample lies in [−𝑑, 𝑑], and 𝑑 ≤ 127 is asserted at compile time above.
            #[allow(clippy::cast_possible_truncation)]
            let sample = self.next() as i8;
            *e = sample;
        }
    }

    /// 𝑆𝑎𝑚𝑝𝑙𝑒𝑀𝑎𝑡𝑟𝑖𝑥 into a matrix modulo 𝑞: the same samples, as their residues.
    pub(crate) fn sample_mod_q_out(&mut self, out: &mut [u16]) {
        for e in out.iter_mut() {
            *e = self.next() as u16;
        }
    }
}

/// 𝑆𝑎𝑚𝑝𝑙𝑒 (Section 7.5), in constant time over the whole of 𝑇𝜒.
pub(crate) fn sample(r: u16, T_chi: &[u16]) -> i16 {
    // 1. 𝑡 ← (𝑟1, 𝑟2, …, 𝑟15)
    // The barrier hides 𝑡's range from the optimiser. Without it, rustc nightly 1.98.0 (LLVM
    // 22.1.6) and 1.94.1 recognise step 3's wrapped difference as the comparison 𝑡 > 𝑇𝜒(𝑖) and
    // lower it on thumbv6m-none-eabi as a compare and branch on 𝑡; with it, those builds of this
    // body hold no branch on 𝑡 at opt-levels 3, s and z there or on riscv32i-unknown-none-elf
    // (dev_scripts/check_frodokem_ct_asm.sh).
    let t = value_barrier((r >> 1) as u32);
    // 2. 𝑒 ← 0
    let mut e = 0u32;
    // 3. For 𝑖 = 0 to 𝑑 − 1: (in constant time) if 𝑡 > 𝑇𝜒(𝑖) then 𝑒 ← 𝑒 + 1.
    //    Both are below 2^15, so 𝑇𝜒(𝑖) − 𝑡 wraps, setting the top bit, exactly when 𝑡 > 𝑇𝜒(𝑖).
    // 𝑇𝜒 is a parameter set's table, with 𝑑 + 1 ≥ 1 entries, so its length less one does not
    // wrap and is in bounds.
    #[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
    let T_chi_d = &T_chi[..T_chi.len() - 1];
    for &T in T_chi_d {
        e = e.wrapping_add((T as u32).wrapping_sub(t) >> 31);
    }
    // 4. 𝑒 ← (−1)^𝑟0 ∙ 𝑒, as a mask: (𝑒 ⊕ −𝑟0) + 𝑟0 negates 𝑒 when 𝑟0 = 1.
    let r0 = (r & 1) as u32;
    let e = (e ^ r0.wrapping_neg()).wrapping_add(r0);
    // 5. Output 𝑒, in [−𝑑, 𝑑]: a two's-complement `u32`, whose low 16 bits are the `i16` it is.
    #[allow(clippy::cast_possible_truncation)]
    let e = e as i16;
    e
}

/// Coefficient `idx` of a packed matrix: 𝑃𝑎𝑐𝑘 with 𝐷 = 16 (Sections 7.2 and 7.4) puts each
/// coefficient's bits most significant first, which is the big-endian byte order.
// `idx` is below the matrix's coefficient count at every call (a loop over the matrix's own
// dimensions), and the packed matrix holds two bytes per coefficient, so 2·`idx` + 1 <
// `packed.len()` ≤ 2𝑛𝑛̅ ≤ 21504.
#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
#[inline(always)]
pub(crate) fn packed_coeff(packed: &[u8], idx: usize) -> u16 {
    u16::from_be_bytes([packed[2 * idx], packed[2 * idx + 1]])
}

/// Writes coefficient `idx` of a packed matrix; see [`packed_coeff`].
// As for `packed_coeff`: `idx` is below the matrix's coefficient count at every call, so
// 2·`idx` + 2 ≤ `packed.len()` ≤ 21504.
#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
#[inline(always)]
pub(crate) fn set_packed_coeff(packed: &mut [u8], idx: usize, value: u16) {
    packed[2 * idx..2 * idx + 2].copy_from_slice(&value.to_be_bytes());
}

/// The inner product of a row of A with a row of S^T, modulo 𝑞.
#[inline(always)]
pub(crate) fn dot(a: &[u16], s: &[i16]) -> u16 {
    a.iter().zip(s).fold(0u16, |acc, (&x, &y)| acc.wrapping_add(x.wrapping_mul(y as u16)))
}

/// The inner product of a row of A with a row of S^T held as `i8` samples, modulo 𝑞.
#[inline(always)]
pub(crate) fn dot_i8(a: &[u16], s: &[i8]) -> u16 {
    a.iter().zip(s).fold(0u16, |acc, (&x, &y)| acc.wrapping_add(x.wrapping_mul(y as i16 as u16)))
}

/// A ← 𝐺𝑒𝑛(𝑠𝑒𝑒𝑑A), as the generator of its rows.
pub(crate) fn generator<P: FrodoKEMParams>(seed_A: &[u8; SEED_A_LEN]) -> P::Gen {
    // The generator's row length is written separately from 𝑛 in each parameter set.
    const { assert!(<P::Gen as MatrixGenerator>::N == P::n) };
    P::Gen::new(seed_A)
}

/// 𝐸𝑛𝑐𝑜𝑑𝑒(𝑢) (Section 7.3), added into `C`: each 𝐵-bit string of 𝑢, least significant bit
/// first, times 𝑞/2^𝐵 = 2^(𝐷−𝐵).
pub(crate) fn encode_add<P: FrodoKEMParams>(u: &[u8], C: &mut [u16; NBAR * NBAR]) {
    debug_assert_eq!(u.len(), const { P::B * NBAR * NBAR / 8 });
    let shift = const { coding_shift::<P>() };
    for (idx, c) in C.iter_mut().enumerate() {
        let mut k = 0u16;
        for l in 0..P::B {
            // `idx` < 𝑛̅² = 64 and `l` < 𝐵 ≤ 4, so `bit` < 𝐵𝑛̅² ≤ 256.
            #[allow(clippy::arithmetic_side_effects)]
            let bit = idx * P::B + l;
            // `bit >> 3` < 𝐵𝑛̅²/8 = `u.len()`.
            #[allow(clippy::indexing_slicing)]
            let byte = u[bit >> 3];
            k |= (((byte >> (bit & 7)) & 1) as u16) << l;
        }
        *c = c.wrapping_add(k << shift);
    }
}

/// 𝐷 − 𝐵, the shift between a 𝐵-bit string and its coefficient in 𝐸𝑛𝑐𝑜𝑑𝑒 and 𝐷𝑒𝑐𝑜𝑑𝑒, for
/// 1 ≤ 𝐵 < 𝐷 (Table A.1 has 𝐵 = 3 and 4), which it asserts.
// The assertion leaves 𝐵 < 𝐷, so 𝐷 − 𝐵 ≥ 1.
#[allow(clippy::arithmetic_side_effects)]
const fn coding_shift<P: FrodoKEMParams>() -> usize {
    assert!(P::B >= 1 && P::B < D);
    D - P::B
}

/// 𝐷𝑒𝑐𝑜𝑑𝑒(M) (Section 7.3) into `u`: each coefficient rounded to ⌊(M𝑖,𝑗 + 2^(𝐷−𝐵−1))/2^(𝐷−𝐵)⌋
/// modulo 2^𝐵, and the 𝐵-bit strings concatenated least significant bit first.
pub(crate) fn decode_out<P: FrodoKEMParams>(M: &[u16; NBAR * NBAR], u: &mut [u8]) {
    debug_assert_eq!(u.len(), const { P::B * NBAR * NBAR / 8 });
    let shift = const { coding_shift::<P>() };
    let half = const { 1u32 << (coding_shift::<P>() - 1) };
    let mask = const { (1u32 << P::B) - 1 };
    u.fill(0);
    for (idx, &m) in M.iter().enumerate() {
        let k = ((m as u32).wrapping_add(half) >> shift) & mask;
        for l in 0..P::B {
            // `idx` < 𝑛̅² = 64 and `l` < 𝐵 ≤ 4, so `bit` < 𝐵𝑛̅² ≤ 256.
            #[allow(clippy::arithmetic_side_effects)]
            let bit = idx * P::B + l;
            // `bit >> 3` < 𝐵𝑛̅²/8 = `u.len()`.
            #[allow(clippy::indexing_slicing)]
            let byte = &mut u[bit >> 3];
            *byte |= (((k >> l) & 1) as u8) << (bit & 7);
        }
    }
}

#[cfg(test)]
// Test code: a panic is how a test reports failure, and its indices, casts and arithmetic are on
// fixed values.
#[allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable
)]
mod tests {
    use super::*;
    use crate::frodokem_common::params::{
        FrodoKEM976SHAKEParams, FrodoKEM1344SHAKEParams, FrodoKEMParamsInternal,
    };

    /// `sample` against step 3 written as the spec's comparison, and against the wrapped
    /// difference without the barrier, for every 𝑟 and both tables.
    #[test]
    fn test_sample_matches_section_7_5_for_every_r() {
        for T_chi in [FrodoKEM976SHAKEParams::T_chi, FrodoKEM1344SHAKEParams::T_chi] {
            for r in 0..=u16::MAX {
                let t = (r >> 1) as u32;
                let d = &T_chi[..T_chi.len() - 1];
                let by_compare = d.iter().filter(|&&T| t > T as u32).count() as i16;
                let by_shift =
                    d.iter().map(|&T| (T as u32).wrapping_sub(t) >> 31).sum::<u32>() as i16;
                let sign = if r & 1 == 1 { -1 } else { 1 };
                assert_eq!(sample(r, T_chi), sign * by_compare, "r = {r}");
                assert_eq!(by_shift, by_compare, "r = {r}");
            }
        }
    }
}
