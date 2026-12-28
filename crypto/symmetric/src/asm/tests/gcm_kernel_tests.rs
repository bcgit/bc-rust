//! GCM's fused bulk loops against the same work done step by step: the counter blocks through
//! `encrypt_blocks`, XORed into the data, and each ciphertext block folded into GHASH with
//! `ghash_mul`, in order (SP 800-38D Algorithms 2 and 3). Random keys of all three sizes, random
//! nonces, hash subkeys and starting states, zero to five groups, and counters that wrap past
//! `2^32 - 1`, in both directions, at every group width (sixteen on x86-64), and in both forms of
//! the eight-block loop: compiler-scheduled and hand-interleaved; and the one- to three-block
//! tail kernels. On x86-64 every tier the CPU allows runs the same inputs.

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
use crate::asm::{Aes, Block, Element, Power, power};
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

/// `X1` read as GHASH reads a block: the first eight bytes big-endian, then the last eight.
fn element(block: &Block) -> Element {
    let (halves, _) = block.as_chunks::<8>();
    [u64::from_be_bytes(halves[0]), u64::from_be_bytes(halves[1])]
}

/// The step-by-step reference: GCTR over `blocks` from counter `first`, then GHASH over the
/// ciphertext from `y`. Returns the new `y`; `blocks` is transformed in place.
// The kernels' arguments, plus the direction.
#[allow(clippy::too_many_arguments)]
fn reference<const N: usize>(
    cx: Aes,
    w: &[Block; N],
    nonce: &[u8; 12],
    first: u32,
    h: &Element,
    mut y: Element,
    blocks: &mut [Block],
    encrypting: bool,
) -> Element {
    let mut counter = first;
    for block in blocks.iter_mut() {
        let mut ks = [[0u8; 16]];
        ks[0][..12].copy_from_slice(nonce);
        ks[0][12..].copy_from_slice(&counter.to_be_bytes());
        counter = counter.wrapping_add(1);
        cx.encrypt_blocks(w, &mut ks);
        let input = *block;
        for (b, k) in block.iter_mut().zip(ks[0]) {
            *b ^= k;
        }
        let ciphertext = if encrypting { *block } else { input };
        let x = element(&ciphertext);
        y = cx.ghash_mul(&[y[0] ^ x[0], y[1] ^ x[1]], h);
    }
    y
}

/// `[H^G, ..., H^2, H]` for `G` = 8 or 16, as the kernels take it.
fn powers<const G: usize>(cx: Aes, h: &Element) -> [Power; G] {
    let mut p = [*h; G];
    for i in (0..G - 1).rev() {
        p[i] = cx.ghash_mul(&p[i + 1], h);
    }
    p.map(|x| power(&x))
}

fn check<const N: usize>(cx: Aes, w: &[Block; N], rng: &mut Xorshift) {
    let mut nonce = [0u8; 12];
    rng.fill(&mut nonce);
    let h = rng.element();
    let p = powers::<8>(cx, &h);
    let h8 = [[p[0], p[1], p[2], p[3]], [p[4], p[5], p[6], p[7]]];
    let h4 = [p[4], p[5], p[6], p[7]];
    let y0 = rng.element();
    // Half the runs start just below the wrap, so a group straddles 2^32 - 1 -> 0.
    let first = if rng.next_u64() & 1 == 0 { rng.next_u64() as u32 } else { u32::MAX - 3 };
    let group_count = (rng.next_u64() % 6) as usize;

    // Eight-block groups.
    let data: Vec<[Block; 8]> =
        (0..group_count).map(|_| core::array::from_fn(|_| rng.block())).collect();
    for encrypting in [true, false] {
        let mut plain: Vec<Block> = data.iter().flatten().copied().collect();
        let want_y = reference(cx, w, &nonce, first, &h, y0, &mut plain, encrypting);
        // The compiler-scheduled loop and the hand-interleaved one.
        for interleaved in [false, true] {
            let mut fused = data.clone();
            let mut y = y0;
            match (encrypting, interleaved) {
                (true, false) => cx.gcm_encrypt8(w, &nonce, first, &h8, &mut y, &mut fused),
                (false, false) => cx.gcm_decrypt8(w, &nonce, first, &h8, &mut y, &mut fused),
                (true, true) => {
                    cx.gcm_encrypt8_interleaved(w, &nonce, first, &h8, &mut y, &mut fused)
                }
                (false, true) => {
                    cx.gcm_decrypt8_interleaved(w, &nonce, first, &h8, &mut y, &mut fused)
                }
            }
            let got: Vec<Block> = fused.iter().flatten().copied().collect();
            let form = if interleaved { "interleaved" } else { "scheduled" };
            assert_eq!(got, plain, "8-block groups ({form}), encrypting={encrypting}, data");
            assert_eq!(y, want_y, "8-block groups ({form}), encrypting={encrypting}, GHASH");
        }
    }

    // Four-block groups.
    let data: Vec<[Block; 4]> =
        (0..group_count).map(|_| core::array::from_fn(|_| rng.block())).collect();
    for encrypting in [true, false] {
        let mut fused = data.clone();
        let mut y = y0;
        if encrypting {
            cx.gcm_encrypt4(w, &nonce, first, &h4, &mut y, &mut fused);
        } else {
            cx.gcm_decrypt4(w, &nonce, first, &h4, &mut y, &mut fused);
        }
        let mut plain: Vec<Block> = data.iter().flatten().copied().collect();
        let want_y = reference(cx, w, &nonce, first, &h, y0, &mut plain, encrypting);
        let got: Vec<Block> = fused.iter().flatten().copied().collect();
        assert_eq!(got, plain, "4-block groups, encrypting={encrypting}, data");
        assert_eq!(y, want_y, "4-block groups, encrypting={encrypting}, GHASH");
    }

    // One, two and three blocks through the small fused kernels, from `first` and from the last
    // two counters below the wrap, so a tail straddles 2^32 - 1 -> 0.
    for start in [first, u32::MAX - 1, u32::MAX] {
        for encrypting in [true, false] {
            tail::<N, 1>(cx, w, &nonce, start, &h, &h4, y0, encrypting, rng);
            tail::<N, 2>(cx, w, &nonce, start, &h, &h4, y0, encrypting, rng);
            tail::<N, 3>(cx, w, &nonce, start, &h, &h4, y0, encrypting, rng);
        }
    }

    // Sixteen-block groups, on x86-64, whose proof has them: the AVX-512 kernels on a proof of
    // that tier, the four-block loop on any other.
    #[cfg(target_arch = "x86_64")]
    {
        let p = powers::<16>(cx, &h);
        let h16: [[Power; 4]; 4] = core::array::from_fn(|r| core::array::from_fn(|i| p[4 * r + i]));
        let data: Vec<[Block; 16]> =
            (0..group_count).map(|_| core::array::from_fn(|_| rng.block())).collect();
        for encrypting in [true, false] {
            let mut fused = data.clone();
            let mut y = y0;
            if encrypting {
                cx.gcm_encrypt16(w, &nonce, first, &h16, &mut y, &mut fused);
            } else {
                cx.gcm_decrypt16(w, &nonce, first, &h16, &mut y, &mut fused);
            }
            let mut plain: Vec<Block> = data.iter().flatten().copied().collect();
            let want_y = reference(cx, w, &nonce, first, &h, y0, &mut plain, encrypting);
            let got: Vec<Block> = fused.iter().flatten().copied().collect();
            assert_eq!(got, plain, "16-block groups, encrypting={encrypting}, data");
            assert_eq!(y, want_y, "16-block groups, encrypting={encrypting}, GHASH");
        }
    }
}

/// `B` blocks through `gcm_encrypt_tail` / `gcm_decrypt_tail` against the step-by-step reference.
// The kernels' arguments, plus the reference's `H`, the direction and the generator.
#[allow(clippy::too_many_arguments)]
fn tail<const N: usize, const B: usize>(
    cx: Aes,
    w: &[Block; N],
    nonce: &[u8; 12],
    first: u32,
    h: &Element,
    h4: &[Power; 4],
    y0: Element,
    encrypting: bool,
    rng: &mut Xorshift,
) {
    let data: [Block; B] = core::array::from_fn(|_| rng.block());
    let mut fused = data;
    let mut y = y0;
    if encrypting {
        cx.gcm_encrypt_tail(w, nonce, first, h4, &mut y, &mut fused);
    } else {
        cx.gcm_decrypt_tail(w, nonce, first, h4, &mut y, &mut fused);
    }
    let mut plain = data;
    let want_y = reference(cx, w, nonce, first, h, y0, &mut plain, encrypting);
    assert_eq!(fused, plain, "{B}-block tail, encrypting={encrypting}, data, first={first}");
    assert_eq!(y, want_y, "{B}-block tail, encrypting={encrypting}, GHASH, first={first}");
}

/// Every proof to test with: on x86-64 the detected proof at each tier the CPU allows, narrowest
/// first, so one run compares the AES-NI, VAES and AVX-512 kernels on the same inputs against the
/// same step-by-step reference; elsewhere the one proof.
fn proofs(cx: Aes) -> Vec<Aes> {
    #[cfg(target_arch = "x86_64")]
    return cx.each_tier().collect();
    #[cfg(not(target_arch = "x86_64"))]
    return std::vec![cx];
}

#[test]
fn fused_loops_match_gctr_then_ghash() {
    let Some(cx) = crate::asm::tests::common::cx() else { return };
    let tiers = proofs(cx);
    #[cfg(target_arch = "x86_64")]
    std::println!("tiers run: {:?}", tiers.iter().map(|t| t.tier_name()).collect::<Vec<_>>());
    for tier in tiers {
        // The same seed for every tier, so each sees the same keys, nonces and data.
        let mut rng = Xorshift(0x2545_f491_4f6c_dd1d);
        for _ in 0..100 {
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

/// Decryption of what encryption produced recovers the data and leaves the same GHASH state:
/// both hash the ciphertext.
#[test]
fn decryption_inverts_encryption_with_the_same_hash() {
    let Some(cx) = crate::asm::tests::common::cx() else { return };
    let mut rng = Xorshift(0x9e37_79b9_7f4a_7c15);
    let w = expanded_256(cx, &[0x5a; 32]);
    let h = rng.element();
    let p = powers::<8>(cx, &h);
    let h8 = [[p[0], p[1], p[2], p[3]], [p[4], p[5], p[6], p[7]]];
    let data: Vec<[Block; 8]> = (0..3).map(|_| core::array::from_fn(|_| rng.block())).collect();
    let mut buf = data.clone();
    let (mut ye, mut yd) = ([0, 0], [0, 0]);
    cx.gcm_encrypt8(&w, &[7; 12], 2, &h8, &mut ye, &mut buf);
    cx.gcm_decrypt8(&w, &[7; 12], 2, &h8, &mut yd, &mut buf);
    assert_eq!(buf, data);
    assert_eq!(ye, yd);

    // The same across the two eight-block forms: each decrypts the other's output.
    let (mut ye, mut yd) = ([0, 0], [0, 0]);
    cx.gcm_encrypt8_interleaved(&w, &[7; 12], 2, &h8, &mut ye, &mut buf);
    cx.gcm_decrypt8(&w, &[7; 12], 2, &h8, &mut yd, &mut buf);
    assert_eq!(buf, data);
    assert_eq!(ye, yd);
    let (mut ye, mut yd) = ([0, 0], [0, 0]);
    cx.gcm_encrypt8(&w, &[7; 12], 2, &h8, &mut ye, &mut buf);
    cx.gcm_decrypt8_interleaved(&w, &[7; 12], 2, &h8, &mut yd, &mut buf);
    assert_eq!(buf, data);
    assert_eq!(ye, yd);
}
