//! The purpose of this binary is to perform a single run of the primitive under test so that
//! its peak memory usage can be measured with:
//!
//! ```text
//! valgrind --tool=massif --heap=no --stacks=yes -- target/release/bench_tss1_mem_usage > /dev/null
//!
//! ms_print massif.out.*
//! ```
//!
//! Make sure you build in release mode!
//!
//! The `tss1` module docs' stack table is the deepest frame chain from each [`measure`] instance
//! down, as for the ECC CDH harness; `main` calls every bench for that build so none is
//! dead-stripped.
//!
//! Note: print!() forces the compiler not to optimize away the actual code. The name of the bench
//! goes to stderr so that the junk on stdout can be piped to /dev/null.
//!
//! Main is at the bottom, controls which bench is actually run.
//!
//! A split is of a 32-byte secret into five shares at threshold 3, drawing from an OS-seeded
//! HashDRBG_SHA512; a recombination is of three shares of SAM TSS v1.0's test vector TV011B_6.
//! Neither's stack depends on the lengths, the threshold or the number of shares.

#![allow(dead_code)]
#![allow(unused_imports)]

use core::hint::black_box;
use core::num::NonZeroU8;

use bouncycastle::rng::HashDRBG_SHA512;
use bouncycastle::symmetric::tss1::{Poly011B, Poly011D, TSS1, TSS1Polynomial};

/// Runs the operation under measurement out of line, so that its frames sit below one symbol
/// the stack-table method can root a call chain at.
#[inline(never)]
fn measure<T>(f: impl FnOnce() -> T) -> T {
    f()
}

/// This exists so that /usr/bin/time can measure the base memory footprint of the harness.
fn bench_do_nothing() {
    eprintln!("DoNothing");

    print!("{}", 1 + 1);
}

/// Splits a 32-byte secret into five shares at threshold 3, in buffers on this frame.
fn run_split<P: TSS1Polynomial>(name: &str) {
    eprintln!("{name}");
    let mut rng = HashDRBG_SHA512::new_from_os();
    let secret = black_box([0x2Bu8; 32]);
    let threshold = NonZeroU8::new(black_box(3)).unwrap();
    let mut shares = [[0u8; 33]; 5];
    measure(|| {
        let [a, b, c, d, e] = &mut shares;
        TSS1::<P>::split_out(&secret, threshold, &mut rng, &mut [a, b, c, d, e]).unwrap();
    });
    print!("{:x?}", shares);
}

/// TV011B_6's shares 1, 2 and 3 (Section 2.4.1.6), with their IDs.
const TV011B_6_SHARES: [[u8; 16]; 3] = [
    [
        0x01, 0x7B, 0x73, 0xF0, 0x19, 0x0E, 0x27, 0x24, 0x93, 0xA0, 0x3A, 0x7A, 0x8D, 0x24, 0x2C,
        0xE9,
    ],
    [
        0x02, 0xAC, 0xFE, 0x79, 0x00, 0x58, 0x3B, 0x52, 0xD8, 0x77, 0x66, 0x54, 0x15, 0x10, 0x67,
        0x87,
    ],
    [
        0x03, 0xD6, 0x8F, 0x8A, 0x1D, 0x53, 0x1A, 0x71, 0x43, 0xDE, 0x56, 0x25, 0x94, 0x39, 0x45,
        0x61,
    ],
];

/// Recombines a 15-byte secret from three shares at threshold 3.
fn run_recombine<P: TSS1Polynomial>(name: &str) {
    eprintln!("{name}");
    let shares = black_box(TV011B_6_SHARES);
    let threshold = NonZeroU8::new(black_box(3)).unwrap();
    let mut secret = [0u8; 15];
    measure(|| {
        TSS1::<P>::recombine_out(&[&shares[0], &shares[1], &shares[2]], threshold, &mut secret)
            .unwrap();
    });
    print!("{:x?}", secret);
}

fn bench_tss1_011b_split_out() {
    run_split::<Poly011B>("TSS1_011B/split_out")
}

fn bench_tss1_011d_split_out() {
    run_split::<Poly011D>("TSS1_011D/split_out")
}

fn bench_tss1_011b_recombine_out() {
    run_recombine::<Poly011B>("TSS1_011B/recombine_out")
}

fn bench_tss1_011d_recombine_out() {
    run_recombine::<Poly011D>("TSS1_011D/recombine_out")
}

fn main() {
    bench_tss1_011b_split_out()
    // bench_do_nothing()
    // bench_tss1_011d_split_out()
    // bench_tss1_011b_recombine_out()
    // bench_tss1_011d_recombine_out()
}
