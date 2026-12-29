//! AES-GCM fed in pieces: every way of cutting the input the families in `common/split_input.rs`
//! list must give, byte for byte, the ciphertext and tag of the whole message in one call, in both
//! directions. A fault in how a worker buffers a partial block, a held-back tag or a group of blocks
//! shows here as a split whose output differs.
//!
//! # The reference
//!
//! The reference is the whole message in one `do_encrypt_out` call, between one `do_update_aad`
//! and `do_encrypt_final_detached`, on a GCM worker over the `Bitsliced` engine: pure-Rust AES,
//! the separate CTR and GHASH steps, no AES kernel of the `asm` module and no in-place helper.
//! Its GHASH multiplies on the CPU's GHASH kernel where the process has one and its cap allows it
//! (`GhashPowers::new` asks `aes::engine_cap::detect_self_tested`), so the reference varies the
//! AES engine only: the portable GHASH is tied in by the pins, which hold in a build without
//! `asm`, where GHASH is portable as well, and by `modes::gcm`'s `ghash::tests`, which hold each
//! GHASH kernel to a bit-serial reference. That
//! engine and route are pinned against the GCM vectors by `aes_gcm_tests.rs`,
//! `aes_gcm_wycheproof.rs`, `aes_gcm_bc_java_tests.rs` and `aes_gcm_bc-test-data.rs`, and the
//! reference itself is pinned here per key size by a hard-coded tag and the first and last 16
//! bytes of ciphertext of the 128 KiB message, so a change to the reference route cannot pass
//! unnoticed.
//!
//! # Under test
//!
//! The default engine's workers (on AArch64 or x86-64 with `asm`, the fused AES and GHASH kernels),
//! fed:
//! - a 131072-byte and a 131079-byte message, under the large families: `head`, `head-boundary`,
//!   `growing`, `random` (32 splits), `empty-calls`, `tail`, `tail-boundary`;
//! - every message length 0..=64 under every two-way split, and 0..=33 under every three-way split;
//! - with no AAD (and AAD given as empty calls), and with 13 and 37 bytes of AAD fed as one byte
//!   then the rest, and with empty AAD calls between its pieces; AAD with an empty message;
//! - 4103 and 16391 bytes of AAD under the large families, with a 37-byte and an empty message,
//!   which run the AAD through the hash-only GHASH kernels in every way it can be cut.
//!
//! Encryption is checked against the reference ciphertext and tag. Decryption runs every split
//! encryption runs, twice: with the tag detached (`do_decrypt_final_detached`), and with the tag
//! at the end of the stream (`do_decrypt_final`), where the worker holds back the last 16 bytes
//! as a possible tag. The second also runs `tag-cut` (every cut from one byte before the
//! ciphertext/tag boundary to the end), `tag-last-piece` (a last piece of each size 0..=33),
//! `tag-alone` and `tag-bytewise`. Every call's output is checked against what the out-len
//! method promised for it, and the sum against the message length. A one-bit change to the first,
//! middle or last byte of the ciphertext, or to the tag, under three splits each, must fail the
//! tag check in both decryption forms. The in-place single-shot calls are checked at every length
//! 0..=300 and at the two large lengths, both directions, against the same reference.
//!
//! A failure names the key size, direction, family, pieces and the first differing offset. The
//! driver is `common/gcm_split_input.rs`, shared with `sm4_gcm_split_input_tests.rs`.
//!
//! # In every build
//!
//! Each test's reference outputs, ciphertext and tag of every message, hash to [`PINS`], made from
//! the portable engine (`common/engine_pins.rs`). With `fips`, where a key on `Bitsliced` is
//! refused in a process that runs AES on the CPU's instructions (`aes_fips_named_engine_tests.rs`),
//! the reference is the default engine's own whole-message route: the feedings are held to that,
//! and the pin is the only tie to the portable engine. Every feeding runs in every process; in one
//! whose engine is the portable one (`BC_AES_ENGINE=portable`, no `asm`, or a CPU without the
//! instructions) they are of the portable route's streaming and buffering, which is split-tested
//! in this file.

#![cfg(feature = "std")]

#[path = "common/split_input.rs"]
mod split_input;

#[path = "common/gcm_split_input.rs"]
mod gcm_split_input;

#[path = "common/engine_pins.rs"]
#[allow(dead_code, reason = "the engine agreement files' feedings and comparison go unused")]
mod engine_pins;

use bouncycastle_symmetric::aes::hazmat::AESInternal;
#[cfg(not(feature = "fips"))]
use bouncycastle_symmetric::aes::hazmat::engine::Bitsliced;
use bouncycastle_symmetric::aes::hazmat::engine::DefaultEngine;
use bouncycastle_symmetric::aes::{AES128Params, AES192Params, AES256Params};
use engine_pins::check_pin;
use gcm_split_input::{LARGE, Tag, large, long_aad, single_shot, small};

type Def128 = AESInternal<AES128Params, DefaultEngine<AES128Params>>;
type Def192 = AESInternal<AES192Params, DefaultEngine<AES192Params>>;
type Def256 = AESInternal<AES256Params, DefaultEngine<AES256Params>>;
#[cfg(not(feature = "fips"))]
type Ref128 = AESInternal<AES128Params, Bitsliced<AES128Params>>;
#[cfg(not(feature = "fips"))]
type Ref192 = AESInternal<AES192Params, Bitsliced<AES192Params>>;
#[cfg(not(feature = "fips"))]
type Ref256 = AESInternal<AES256Params, Bitsliced<AES256Params>>;
// With `fips` the reference is the default engine (see the header).
#[cfg(feature = "fips")]
type Ref128 = Def128;
#[cfg(feature = "fips")]
type Ref192 = Def192;
#[cfg(feature = "fips")]
type Ref256 = Def256;

/// The SHA-256 of each test's reference transcript over the portable engine
/// (`common/engine_pins.rs`), which the driver records (`common/gcm_split_input.rs`).
const PINS: &[(&str, &str)] = &[
    ("large_128", "8090ed0cd6e46d6cb8deffaebef7dda34c6837c3964eb8537c64483d88533443"),
    ("large_192", "f89e448225a87cc7da66ea84b56c47f7ec8a834a9822533ff4bdcae1ff664be8"),
    ("large_256", "6c6ec3c83acbbc027866aa0da834fe3067dd24e443261b6cef68cd0e9e5fa645"),
    ("small_128", "81e628bf0337d8559fb3dcc740565d8c31fec3acc14fae2d0791a40ef33a778e"),
    ("small_192", "5cd1e9048d51a8845f70757ad280df19888698df19d7deb4ddc221a398d387e5"),
    ("small_256", "f4bb839b6429b56d78e6ec2206c5dfbb6ce9f71d63d1057fe24c05d80916fd2e"),
    ("long_aad_128", "670e5bca469cf01577b9633b0c0e673ca127e9f6f2cca5f8ae37610a71de8a8f"),
    ("long_aad_256", "faf9433e3c14eb72dbcd090556168ed431e9af60f07f1df88a97a9e9039e39be"),
    ("single_shot_128", "d3df42d94dc2840f8dc1fdf43ffefe18be463dfb836251bb635ab626bf43e1f4"),
    ("single_shot_192", "12bd5b4426e2b91a2e43233f5d33af74e6b260cc5f47ed18813642bf1530c1d9"),
    ("single_shot_256", "ae68b88c21f48212a1f1e7934106775dba15af849ed78cea301ac5fe041d87f5"),
];

const SEED128: u64 = 0x510e_527f_ade6_82d1;
const SEED192: u64 = 0x9b05_688c_2b3e_6c1f;
const SEED256: u64 = 0x1f83_d9ab_fb41_bd6b;

#[test]
fn large_messages_aes128() {
    let mut transcript = Vec::new();
    large::<16, Ref128, Def128>(SEED128, &LARGE, PINNED_128, &mut transcript);
    check_pin("large_128", PINS, &transcript);
}

#[test]
fn large_messages_aes192() {
    let mut transcript = Vec::new();
    large::<24, Ref192, Def192>(SEED192, &LARGE, PINNED_192, &mut transcript);
    check_pin("large_192", PINS, &transcript);
}

#[test]
fn large_messages_aes256() {
    let mut transcript = Vec::new();
    large::<32, Ref256, Def256>(SEED256, &LARGE, PINNED_256, &mut transcript);
    check_pin("large_256", PINS, &transcript);
}

#[test]
fn small_messages_aes128() {
    let mut transcript = Vec::new();
    small::<16, Ref128, Def128>(SEED128, &mut transcript);
    check_pin("small_128", PINS, &transcript);
}

#[test]
fn small_messages_aes192() {
    let mut transcript = Vec::new();
    small::<24, Ref192, Def192>(SEED192, &mut transcript);
    check_pin("small_192", PINS, &transcript);
}

#[test]
fn small_messages_aes256() {
    let mut transcript = Vec::new();
    small::<32, Ref256, Def256>(SEED256, &mut transcript);
    check_pin("small_256", PINS, &transcript);
}

#[test]
fn long_aad_aes128() {
    let mut transcript = Vec::new();
    long_aad::<16, Ref128, Def128>(SEED128, &mut transcript);
    check_pin("long_aad_128", PINS, &transcript);
}

#[test]
fn long_aad_aes256() {
    let mut transcript = Vec::new();
    long_aad::<32, Ref256, Def256>(SEED256, &mut transcript);
    check_pin("long_aad_256", PINS, &transcript);
}

#[test]
fn single_shot_aes128() {
    let mut transcript = Vec::new();
    single_shot::<16, Ref128, Def128>(SEED128, &mut transcript);
    check_pin("single_shot_128", PINS, &transcript);
}

#[test]
fn single_shot_aes192() {
    let mut transcript = Vec::new();
    single_shot::<24, Ref192, Def192>(SEED192, &mut transcript);
    check_pin("single_shot_192", PINS, &transcript);
}

#[test]
fn single_shot_aes256() {
    let mut transcript = Vec::new();
    single_shot::<32, Ref256, Def256>(SEED256, &mut transcript);
    check_pin("single_shot_256", PINS, &transcript);
}

/// The reference's tag, first and last 16 ciphertext bytes for the 128 KiB message with no AAD,
/// computed on c8a4147e's `Bitsliced` route.
const PINNED_128: (Tag, [u8; 16], [u8; 16]) = (
    [
        0x75, 0x95, 0x85, 0xb8, 0x39, 0xfe, 0x6c, 0x3e, 0xad, 0x5f, 0x63, 0x7a, 0xe9, 0x55, 0xb1,
        0xb4,
    ],
    [
        0xf8, 0x9f, 0x48, 0x58, 0x2c, 0x19, 0x09, 0x0a, 0x11, 0x0a, 0x54, 0x92, 0xb8, 0xa7, 0x7e,
        0xc8,
    ],
    [
        0xfc, 0xb4, 0x32, 0xc4, 0x60, 0xac, 0x00, 0xe6, 0xce, 0xe0, 0xb5, 0x6c, 0x58, 0x68, 0x87,
        0x5e,
    ],
);
const PINNED_192: (Tag, [u8; 16], [u8; 16]) = (
    [
        0x36, 0xd9, 0xca, 0x8f, 0x4e, 0xbf, 0x1e, 0x23, 0x63, 0xa5, 0x10, 0x9f, 0xac, 0x73, 0xa6,
        0x2d,
    ],
    [
        0xa8, 0xe5, 0x12, 0x1b, 0x5d, 0xc2, 0x32, 0x0b, 0x49, 0xc3, 0x2b, 0x98, 0x95, 0xf6, 0x0a,
        0x8a,
    ],
    [
        0x61, 0xee, 0x6c, 0xa9, 0xc4, 0xd1, 0xb8, 0x3e, 0x8a, 0xcc, 0x19, 0x29, 0xad, 0xe9, 0xd1,
        0x98,
    ],
);
const PINNED_256: (Tag, [u8; 16], [u8; 16]) = (
    [
        0x0d, 0x82, 0x8b, 0x80, 0x7f, 0x44, 0x64, 0x5d, 0xd6, 0xa6, 0x25, 0x29, 0x9b, 0xcd, 0x51,
        0x79,
    ],
    [
        0xbd, 0x01, 0x4d, 0x04, 0xab, 0x72, 0x17, 0xaf, 0xff, 0xc3, 0xd9, 0x77, 0x00, 0xf7, 0x77,
        0x93,
    ],
    [
        0x03, 0x77, 0x62, 0xaf, 0xcf, 0x7b, 0x2b, 0x32, 0xe0, 0xe1, 0x33, 0x35, 0x4f, 0x52, 0x15,
        0x93,
    ],
);
