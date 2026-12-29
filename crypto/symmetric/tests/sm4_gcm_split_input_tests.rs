//! SM4-GCM fed in pieces, under every family `aes_gcm_split_input_tests.rs` lists, through the
//! shared driver in `common/gcm_split_input.rs`. SM4 is not AES on the CPU's instructions, so its
//! GCM runs the worker's separate CTR and GHASH steps, and its single-shot calls run the worker in
//! place: the route every permutation but AES on the CPU's instructions takes.
//!
//! SM4 has one engine, so the reference is the same worker given the whole message in one call
//! (one `do_encrypt_out` between one `do_update_aad` and `do_encrypt_final_detached`, no in-place
//! helper). That route is pinned against the SM4-GCM vectors by `sm4_gcm_wycheproof.rs`, and here
//! by the tag and the first and last 16 ciphertext bytes of the [`LENGTH`]-byte message, taken on
//! c8a4147e. The driver's transcript of the reference, which the AES tests pin, goes unused.

#[path = "common/split_input.rs"]
mod split_input;

#[path = "common/engine_pins.rs"]
#[allow(dead_code, reason = "the driver uses `record` alone")]
mod engine_pins;

#[path = "common/gcm_split_input.rs"]
mod gcm_split_input;

use bouncycastle_symmetric::sm4::hazmat::SM4Internal;
use gcm_split_input::{Tag, large, long_aad, single_shot, small};

/// SM4 runs in software, so the large families run over 16 KiB plus seven rather than 128 KiB:
/// still past every boundary size the families use (16383, 16385) and not a block multiple.
const LENGTH: usize = 16391;

const SEED: u64 = 0x5be0_cd19_137e_2179;

#[test]
fn large_messages_sm4() {
    large::<16, SM4Internal, SM4Internal>(SEED, &[LENGTH], PINNED, &mut Vec::new());
}

#[test]
fn small_messages_sm4() {
    small::<16, SM4Internal, SM4Internal>(SEED, &mut Vec::new());
}

#[test]
fn long_aad_sm4() {
    long_aad::<16, SM4Internal, SM4Internal>(SEED, &mut Vec::new());
}

#[test]
fn single_shot_sm4() {
    single_shot::<16, SM4Internal, SM4Internal>(SEED, &mut Vec::new());
}

/// The reference's tag, first and last 16 ciphertext bytes for the [`LENGTH`]-byte message with no AAD,
/// computed on c8a4147e.
const PINNED: (Tag, [u8; 16], [u8; 16]) = (
    [
        0xeb, 0x5d, 0x64, 0x44, 0xe8, 0x23, 0x25, 0x21, 0x19, 0x16, 0xd0, 0xe7, 0x3f, 0x70, 0x10,
        0x7c,
    ],
    [
        0xbc, 0x3c, 0xe4, 0x01, 0xb2, 0xab, 0x5e, 0x43, 0x5e, 0x79, 0xb5, 0x8b, 0xad, 0xed, 0xe9,
        0x59,
    ],
    [
        0xb9, 0x86, 0x52, 0xee, 0x73, 0x5c, 0x8d, 0xb5, 0xd1, 0x7f, 0x3a, 0x2b, 0x60, 0x45, 0x02,
        0x07,
    ],
);
