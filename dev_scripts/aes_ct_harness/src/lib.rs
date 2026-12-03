//! The two bodies of `PlaneWord::splat` from `crypto/symmetric/src/aes/bitslice.rs`, with the barrier the
//! crate applies off x86-64 and aarch64 and without it, each out of line so that it lands in the
//! assembly as one symbol; and the TDES round function, whose `spread` carries the same guard,
//! compiled from the crate's own `des.rs` and `sbox.rs` (included by path, unmodified), with a
//! plain-shift `spread` beside it as the control. `../check_aes_ct_asm.sh` builds this for the
//! Cortex-M0 and RISC-V 32I targets and checks that the barriered bodies hold no multiply, call
//! or branch, and that the plain ones do show the multiply LLVM folds the shifts and ORs into,
//! which is what the check exists to catch. Keep the `splat` bodies the same as the crate's.
//!
//! TSS1's GF(2^8) multiply and inverse are compiled from the crate's own `tss1/field.rs` (included
//! by path, unmodified) over both of its polynomials, and checked for no multiply, call or branch;
//! their control is the multiply with plain masks where the crate's go through
//! `Condition::select`, which LLVM turns back into branches on Cortex-M0.
#![no_std]
#![forbid(unsafe_code)]
#![allow(dead_code)]

use bouncycastle_utils::ct;

// Inside a `tdes` module, as in `bouncycastle-symmetric`, so that their `crate::tdes` paths resolve.
#[path = "../../../crypto/symmetric/src/tdes"]
mod tdes {
    mod des;
    mod sbox;

    #[inline(always)]
    pub(crate) fn rounds(l: u32, r: u32, sk: &[u32; 32]) -> (u32, u32) {
        des::rounds(l, r, sk, false)
    }
}

// Inside a `tss1` module, as in `bouncycastle-symmetric`, so that `field.rs`'s `crate::tss1` path
// resolves; the trait and its two markers stand in for `scheme.rs`'s, with the same constants.
#[path = "../../../crypto/symmetric/src/tss1"]
mod tss1 {
    mod field;

    pub(crate) trait TSS1Polynomial {
        const POLYNOMIAL: u32;
    }

    pub(crate) struct Poly011B;
    impl TSS1Polynomial for Poly011B {
        const POLYNOMIAL: u32 = 0x11B;
    }

    pub(crate) struct Poly011D;
    impl TSS1Polynomial for Poly011D {
        const POLYNOMIAL: u32 = 0x11D;
    }

    #[inline(always)]
    pub(crate) fn mul<P: TSS1Polynomial>(a: u8, b: u8) -> u8 {
        field::mul::<P>(a, b)
    }

    #[inline(always)]
    pub(crate) fn inv<P: TSS1Polynomial>(a: u8) -> u8 {
        field::inv::<P>(a)
    }
}

/// `u32::splat` as the crate compiles it off the fixed-latency targets.
#[inline(never)]
pub fn splat32_barrier(pattern: u16) -> u32 {
    let x = ct::value_barrier(u32::from(pattern));
    x | (x << 16)
}

/// `u64::splat` as the crate compiles it off the fixed-latency targets.
#[inline(never)]
pub fn splat64_barrier(pattern: u16) -> u64 {
    let x = ct::value_barrier(u64::from(pattern));
    x | (x << 16) | (x << 32) | (x << 48)
}

/// The same without the barrier: the positive control, which LLVM may fold into a multiply.
#[inline(never)]
pub fn splat32_plain(pattern: u16) -> u32 {
    let x = u32::from(pattern);
    x | (x << 16)
}

/// The same without the barrier: the positive control, which LLVM may fold into a multiply.
#[inline(never)]
pub fn splat64_plain(pattern: u16) -> u64 {
    let x = u64::from(pattern);
    x | (x << 16) | (x << 32) | (x << 48)
}

/// The TDES round function as the crate compiles it: sixteen DEA rounds over a schedule, with
/// `spread` going through the barrier off the fixed-latency targets.
#[inline(never)]
pub fn tdes_rounds(l: u32, r: u32, sk: &[u32; 32]) -> (u32, u32) {
    tdes::rounds(l, r, sk)
}

/// The crate's `spread` without the barrier: the positive control, which LLVM folds into a
/// multiply by 15 on Cortex-M0.
#[inline(never)]
pub fn spread_plain(v: u32) -> u32 {
    let v = v & 0x1111_1111;
    v | (v << 1) | (v << 2) | (v << 3)
}

/// TSS1's multiply over the polynomial 011B, as the crate compiles it.
#[inline(never)]
pub fn tss1_mul_011b(a: u8, b: u8) -> u8 {
    tss1::mul::<tss1::Poly011B>(a, b)
}

/// TSS1's multiply over the polynomial 011D, as the crate compiles it.
#[inline(never)]
pub fn tss1_mul_011d(a: u8, b: u8) -> u8 {
    tss1::mul::<tss1::Poly011D>(a, b)
}

/// TSS1's inverse over the polynomial 011B, as the crate compiles it: fourteen of the multiply.
#[inline(never)]
pub fn tss1_inv_011b(a: u8) -> u8 {
    tss1::inv::<tss1::Poly011B>(a)
}

/// TSS1's inverse over the polynomial 011D, as the crate compiles it: fourteen of the multiply.
#[inline(never)]
pub fn tss1_inv_011d(a: u8) -> u8 {
    tss1::inv::<tss1::Poly011D>(a)
}

/// TSS1's multiply with plain masks where the crate's go through `Condition::select`: the
/// positive control, which LLVM turns back into branches on Cortex-M0.
#[inline(never)]
pub fn tss1_mul_plain(a: u8, b: u8) -> u8 {
    let b = u32::from(b);
    let mut a_xi = u32::from(a);
    let mut product = 0u32;
    for i in 0..8 {
        product ^= 0u32.wrapping_sub((b >> i) & 1) & a_xi;
        a_xi <<= 1;
        a_xi ^= 0u32.wrapping_sub((a_xi >> 8) & 1) & 0x11B;
    }
    product as u8
}
