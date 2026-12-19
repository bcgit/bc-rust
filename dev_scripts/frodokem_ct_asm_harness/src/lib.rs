//! Copies of three bodies of `bouncycastle_pqc`'s FrodoKEM, each behind an out-of-line wrapper so
//! that it lands in the assembly as one symbol, for `../check_frodokem_ct_asm.sh` to build for the
//! Cortex-M0 and RISC-V 32I targets and grep:
//!
//! - the sampler, `sample` from `crypto/pqc/src/frodokem_common/aux_functions.rs`, over both
//!   parameter sets' 𝑇𝜒 from `params.rs`;
//! - decapsulation's comparison of B′‖C with B′′‖C′ (Section 8.3, step 15), the statement both
//!   forms' `decaps_internal_out` accumulate `diff` with, through `value_barrier`, at a small size
//!   and at FrodoKEM-976's;
//! - the selection of 𝑘′ or 𝑠 that follows it, at both sets' 𝑙𝑒𝑛𝑠𝑒𝑐.
//!
//! The bodies are the library's statements, word for word; the script checks that they still are
//! before it reads any assembly. Every wrapper takes its data through references and writes its
//! result through one, so that nothing is a constant the compiler could fold. Beside them are the
//! controls: the sampler as a search that stops early, the comparison with an early exit, the
//! selection as an `if`, each of which must show a branch the checked body does not; and the
//! comparison with the barrier removed, whose branches are reported, not required.
#![no_std]
#![forbid(unsafe_code)]
#![allow(non_snake_case)]

use bouncycastle_utils::ct::{Condition, value_barrier};

/// 𝑛̅ × 𝑛 for FrodoKEM-976: the coefficients of B′.
const B_LEN: usize = 8 * 976;
/// 𝑛̅ × 𝑛̅: the coefficients of C.
const C_LEN: usize = 8 * 8;
/// The small size, which unrolls.
const SMALL: usize = 16;

/// 𝑇𝜒 for FrodoKEM-976 (Table A.4).
const T_CHI_976: [u16; 11] =
    [5638, 15915, 23689, 28571, 31116, 32217, 32613, 32731, 32760, 32766, 32767];
/// 𝑇𝜒 for FrodoKEM-1344 (Table A.4).
const T_CHI_1344: [u16; 7] = [9142, 23462, 30338, 32361, 32725, 32765, 32767];

/// Coefficient `idx` of a packed matrix: 𝑃𝑎𝑐𝑘 with 𝐷 = 16 (Sections 7.2 and 7.4) puts each
/// coefficient's bits most significant first, which is the big-endian byte order.
#[inline(always)]
pub(crate) fn packed_coeff(packed: &[u8], idx: usize) -> u16 {
    u16::from_be_bytes([packed[2 * idx], packed[2 * idx + 1]])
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

/// The sampler over FrodoKEM-976's 𝑇𝜒.
#[inline(never)]
pub fn frodo_sample_976(r: &u16, out: &mut i16) {
    *out = sample(*r, &T_CHI_976);
}

/// The sampler over FrodoKEM-1344's 𝑇𝜒.
#[inline(never)]
pub fn frodo_sample_1344(r: &u16, out: &mut i16) {
    *out = sample(*r, &T_CHI_1344);
}

/// The control: step 3 as a search that stops at the first 𝑇𝜒(𝑖) not below 𝑡, the
/// variable-time sampler, which must branch on every target.
#[inline(never)]
pub fn frodo_sample_976_search(r: &u16, out: &mut i16) {
    let t = (*r >> 1) as u32;
    let mut e = 0u32;
    for &T in &T_CHI_976[..T_CHI_976.len() - 1] {
        if t <= T as u32 {
            break;
        }
        e += 1;
    }
    let r0 = (*r & 1) as u32;
    *out = ((e ^ r0.wrapping_neg()).wrapping_add(r0)) as i16;
}

/// Decapsulation's comparison, as both forms write it: every coefficient, no early exit.
#[inline(always)]
fn compare<const B: usize, const B2: usize>(
    B_prime_prime: &[u16; B],
    c1: &[u8; B2],
    C_prime: &[u16; C_LEN],
    c2: &[u8; 2 * C_LEN],
) -> u32 {
    let mut diff = 0u32;
    for (idx, &b) in B_prime_prime.iter().enumerate() {
        diff = value_barrier(diff | (b ^ packed_coeff(c1, idx)) as u32);
    }
    for (idx, &c) in C_prime.iter().enumerate() {
        diff = value_barrier(diff | (c ^ packed_coeff(c2, idx)) as u32);
    }
    diff
}

/// The comparison at the small size.
#[inline(never)]
pub fn frodo_compare_small(
    b: &[u16; SMALL],
    c1: &[u8; 2 * SMALL],
    c: &[u16; C_LEN],
    c2: &[u8; 2 * C_LEN],
    out: &mut u32,
) {
    *out = compare(b, c1, c, c2);
}

/// The comparison at FrodoKEM-976's size.
#[inline(never)]
pub fn frodo_compare_976(
    b: &[u16; B_LEN],
    c1: &[u8; 2 * B_LEN],
    c: &[u16; C_LEN],
    c2: &[u8; 2 * C_LEN],
    out: &mut u32,
) {
    *out = compare(b, c1, c, c2);
}

/// The control: the comparison that stops at the first difference.
#[inline(always)]
fn compare_early_exit<const B: usize, const B2: usize>(
    B_prime_prime: &[u16; B],
    c1: &[u8; B2],
    C_prime: &[u16; C_LEN],
    c2: &[u8; 2 * C_LEN],
) -> u32 {
    for (idx, &b) in B_prime_prime.iter().enumerate() {
        if b ^ packed_coeff(c1, idx) != 0 {
            return 1;
        }
    }
    for (idx, &c) in C_prime.iter().enumerate() {
        if c ^ packed_coeff(c2, idx) != 0 {
            return 1;
        }
    }
    0
}

/// The early-exit control at the small size.
#[inline(never)]
pub fn frodo_compare_small_early_exit(
    b: &[u16; SMALL],
    c1: &[u8; 2 * SMALL],
    c: &[u16; C_LEN],
    c2: &[u8; 2 * C_LEN],
    out: &mut u32,
) {
    *out = compare_early_exit(b, c1, c, c2);
}

/// The early-exit control at FrodoKEM-976's size.
#[inline(never)]
pub fn frodo_compare_976_early_exit(
    b: &[u16; B_LEN],
    c1: &[u8; 2 * B_LEN],
    c: &[u16; C_LEN],
    c2: &[u8; 2 * C_LEN],
    out: &mut u32,
) {
    *out = compare_early_exit(b, c1, c, c2);
}

/// The comparison with the barrier removed: reported, not required either way.
#[inline(always)]
fn compare_plain<const B: usize, const B2: usize>(
    B_prime_prime: &[u16; B],
    c1: &[u8; B2],
    C_prime: &[u16; C_LEN],
    c2: &[u8; 2 * C_LEN],
) -> u32 {
    let mut diff = 0u32;
    for (idx, &b) in B_prime_prime.iter().enumerate() {
        diff |= (b ^ packed_coeff(c1, idx)) as u32;
    }
    for (idx, &c) in C_prime.iter().enumerate() {
        diff |= (c ^ packed_coeff(c2, idx)) as u32;
    }
    diff
}

/// The barrier-removed comparison at the small size.
#[inline(never)]
pub fn frodo_compare_small_plain(
    b: &[u16; SMALL],
    c1: &[u8; 2 * SMALL],
    c: &[u16; C_LEN],
    c2: &[u8; 2 * C_LEN],
    out: &mut u32,
) {
    *out = compare_plain(b, c1, c, c2);
}

/// The barrier-removed comparison at FrodoKEM-976's size.
#[inline(never)]
pub fn frodo_compare_976_plain(
    b: &[u16; B_LEN],
    c1: &[u8; 2 * B_LEN],
    c: &[u16; C_LEN],
    c2: &[u8; 2 * C_LEN],
    out: &mut u32,
) {
    *out = compare_plain(b, c1, c, c2);
}

/// Decapsulation's selection, as both forms write it: 𝑘′ if `diff` is zero, else 𝑠, both read.
#[inline(always)]
fn select<const L: usize>(diff: u32, k_prime: &[u8; L], s: &[u8; L], k_bar: &mut [u8; L]) {
    let take_k_prime = Condition::<u32>::is_zero(diff);
    for ((kb, &kp), &s) in k_bar.iter_mut().zip(k_prime).zip(s) {
        let byte = take_k_prime.select(kp as u32, s as u32) as u8;
        *kb = byte;
    }
}

/// The selection at FrodoKEM-976's 𝑙𝑒𝑛𝑠𝑒𝑐.
#[inline(never)]
pub fn frodo_select_24(diff: &u32, k_prime: &[u8; 24], s: &[u8; 24], out: &mut [u8; 24]) {
    select(*diff, k_prime, s, out);
}

/// The selection at FrodoKEM-1344's 𝑙𝑒𝑛𝑠𝑒𝑐.
#[inline(never)]
pub fn frodo_select_32(diff: &u32, k_prime: &[u8; 32], s: &[u8; 32], out: &mut [u8; 32]) {
    select(*diff, k_prime, s, out);
}

/// The control: the selection as an `if` on `diff`.
#[inline(never)]
pub fn frodo_select_24_if(diff: &u32, k_prime: &[u8; 24], s: &[u8; 24], out: &mut [u8; 24]) {
    *out = if *diff == 0 { *k_prime } else { *s };
}
