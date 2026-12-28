//! The CTR kernels against the same work done step by step: each counter block built in memory,
//! put through `encrypt_blocks` one at a time and XORed into the data (SP 800-38A Sec 6.5).
//! Random keys of all three sizes, random nonces with four- and eight-byte counter fields,
//! every length from zero to forty blocks and some longer, starting counters at zero, at random
//! and just below the top of the field. On x86-64 every tier the CPU allows runs the same inputs.

#![cfg(any(
    all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "neon",
        any(
            target_feature = "aes",
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios",
            target_os = "windows"
        )
    ),
    all(target_arch = "x86_64", not(target_env = "sgx"))
))]

use crate::asm::tests::common::Xorshift;
use crate::asm::{Aes, Block};
use std::vec::Vec;

/// [`Aes::expand_128`] into a new schedule.
fn expanded_128(cx: Aes, key: &[u8; 16]) -> [Block; 11] {
    let mut w = [[0u8; 16]; 11];
    cx.expand_128(key, &mut w);
    w
}

/// [`Aes::expand_192`] into a new schedule.
fn expanded_192(cx: Aes, key: &[u8; 24]) -> [Block; 13] {
    let mut w = [[0u8; 16]; 13];
    cx.expand_192(key, &mut w);
    w
}

/// [`Aes::expand_256`] into a new schedule.
fn expanded_256(cx: Aes, key: &[u8; 32]) -> [Block; 15] {
    let mut w = [[0u8; 16]; 15];
    cx.expand_256(key, &mut w);
    w
}

/// The step-by-step reference: block `i` of `data` XORed with CIPHER(`iv` with `[first + i]` in
/// its last `field` bytes, big-endian).
fn reference<const N: usize>(
    cx: Aes,
    w: &[Block; N],
    iv: &Block,
    field: usize,
    first: u64,
    data: &mut [Block],
) {
    for (i, block) in data.iter_mut().enumerate() {
        let j = first + i as u64;
        let mut counter = [*iv];
        let be = j.to_be_bytes();
        counter[0][16 - field..].copy_from_slice(&be[8 - field..]);
        cx.encrypt_blocks(w, &mut counter);
        for (b, k) in block.iter_mut().zip(counter[0]) {
            *b ^= k;
        }
    }
}

fn check<const N: usize>(cx: Aes, w: &[Block; N], rng: &mut Xorshift) {
    for field in [4usize, 8] {
        let mut iv = rng.block();
        iv[16 - field..].fill(0);
        // One past the largest counter the field holds.
        let end: u128 = 1 << (8 * field);
        let lengths = (0..=40).chain([63, 64, 65, 127, 128, 129, 300]);
        for len in lengths {
            let data: Vec<Block> = (0..len).map(|_| rng.block()).collect();
            // At zero, at random, and with the last block at the top of the field.
            let room = end - len as u128;
            let random = (u128::from(rng.next_u64()) % (room + 1)) as u64;
            for first in [0, random, room as u64] {
                let mut want = data.clone();
                reference(cx, w, &iv, field, first, &mut want);
                let mut got = data.clone();
                cx.ctr_xor(w, &iv, first, &mut got);
                assert_eq!(got, want, "field {field}, {len} blocks from {first}");
            }
        }
    }
}

/// Every proof to test with: on x86-64 the detected proof at each tier the CPU allows.
fn proofs(cx: Aes) -> Vec<Aes> {
    #[cfg(target_arch = "x86_64")]
    return cx.each_tier().collect();
    #[cfg(not(target_arch = "x86_64"))]
    return std::vec![cx];
}

#[test]
fn ctr_kernels_match_the_step_by_step_mode() {
    let Some(cx) = crate::asm::tests::common::cx() else { return };
    let tiers = proofs(cx);
    #[cfg(target_arch = "x86_64")]
    std::println!("tiers run: {:?}", tiers.iter().map(|t| t.tier_name()).collect::<Vec<_>>());
    for tier in tiers {
        let mut rng = Xorshift(0x6a09_e667_f3bc_c908);
        for _ in 0..4 {
            let mut k128 = [0u8; 16];
            rng.fill(&mut k128);
            let mut k192 = [0u8; 24];
            rng.fill(&mut k192);
            let mut k256 = [0u8; 32];
            rng.fill(&mut k256);
            check(tier, &expanded_128(tier, &k128), &mut rng);
            check(tier, &expanded_192(tier, &k192), &mut rng);
            check(tier, &expanded_256(tier, &k256), &mut rng);
        }
    }
}

/// Decryption is the same operation: applying the keystream twice gives the data back.
#[test]
fn applying_the_keystream_twice_is_the_identity() {
    let Some(cx) = crate::asm::tests::common::cx() else { return };
    let mut rng = Xorshift(0xbb67_ae85_84ca_a73b);
    let w = expanded_256(cx, &[0x11; 32]);
    let mut iv = rng.block();
    iv[12..].fill(0);
    let data: Vec<Block> = (0..77).map(|_| rng.block()).collect();
    let mut buf = data.clone();
    cx.ctr_xor(&w, &iv, 5, &mut buf);
    assert_ne!(buf, data);
    cx.ctr_xor(&w, &iv, 5, &mut buf);
    assert_eq!(buf, data);
}
