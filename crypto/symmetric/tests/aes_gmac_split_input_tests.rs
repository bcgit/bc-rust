//! AES-GMAC fed in pieces: every way of cutting the input that the families in
//! `common/split_input.rs` list must give the tag of the whole input in one call on a GMAC
//! generator over the `Bitsliced` engine, and the verifier fed the same way must accept that tag
//! and refuse it with one bit changed. The default engine's workers (on AArch64 or x86-64 with
//! `asm`, the hash-only GHASH kernels: eight blocks to a reduction on AArch64, sixteen on x86-64's
//! AVX-512 tier, four on its AES-NI one) are fed a 131072-byte and a 131079-byte input under the
//! large families, and every length 0..=64 under every two-way split and 0..=33 under every
//! three-way split. GMAC itself is held to its vectors by `aes_gmac_wycheproof.rs` and
//! `aes_gmac_bc-test-data.rs`, which run the default engine.
//!
//! # In every build
//!
//! Each test's reference outputs hash to [`PINS`], made from the portable engine
//! (`common/engine_pins.rs`). With `fips`, where a key on `Bitsliced` is refused in a process
//! that runs AES on the CPU's instructions (`aes_fips_named_engine_tests.rs`), the reference is the
//! default engine's own whole-message route: the feedings are held to that, and the pin is the
//! only tie to the portable engine. Every feeding runs in every process; in one whose engine is
//! the portable one (`BC_AES_ENGINE=portable`, no `asm`, or a CPU without the instructions) they
//! are of the portable route's streaming and buffering, which is split-tested in this file.
//!
//! The `Bitsliced` reference varies the AES engine only: a GMAC key over `Bitsliced` still hashes
//! on the CPU's GHASH kernel where the process has one and its cap allows it (`GhashPowers::new`
//! asks `aes::engine_cap::detect_self_tested`). The portable GHASH is tied in by the pins, which
//! hold in a build without `asm`, where GHASH is portable as well, and by `modes::gcm`'s
//! `ghash::tests`, which hold each GHASH kernel to a bit-serial reference.

#![cfg(feature = "std")]

#[path = "common/split_input.rs"]
#[allow(dead_code, reason = "GMAC has no held-back tag, so the tag hold-back splits go unused")]
mod split_input;

#[path = "common/engine_pins.rs"]
#[allow(dead_code, reason = "the engine agreement files' feedings and comparison go unused")]
mod engine_pins;

use bouncycastle_core::hazmat::{ElectronicCodeBook, Mode, NonceMACMode};
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{MACGenerator, MACVerifier};
use bouncycastle_symmetric::aes::hazmat::AESInternal;
#[cfg(not(feature = "fips"))]
use bouncycastle_symmetric::aes::hazmat::engine::Bitsliced;
use bouncycastle_symmetric::aes::hazmat::engine::DefaultEngine;
use bouncycastle_symmetric::aes::{AES128Params, AES192Params, AES256Params};
use bouncycastle_symmetric::modes::{GCM_NONCE_LEN, GMAC};
use engine_pins::{check_pin, record};
use split_input::{Lcg, Split, pieces};

type Nonce = [u8; GCM_NONCE_LEN];
type Tag = [u8; 16];

fn run<P>(
    state: &<GMAC as Mode<P>>::KeyState,
    ctx: &str,
    nonce: &Nonce,
    data: &[u8],
    tag: &Tag,
    splits: &[Split],
) where
    GMAC: NonceMACMode<P, GCM_NONCE_LEN, 16>,
{
    for split in splits {
        let mut g = <GMAC as NonceMACMode<P, GCM_NONCE_LEN, 16>>::generate_init_nonce(state, nonce);
        for piece in pieces(data, split) {
            g.do_update(piece);
        }
        assert_eq!(&g.do_final(), tag, "{ctx} generate {} {:?}", split.family, split.pieces);

        let mut v = <GMAC as NonceMACMode<P, GCM_NONCE_LEN, 16>>::verify_init(state, nonce);
        for piece in pieces(data, split) {
            v.do_update(piece);
        }
        assert!(v.do_verify_final(tag).is_ok(), "{ctx} verify {} {:?}", split.family, split.pieces);
    }
    if let Some(split) = splits.last() {
        let mut bad = *tag;
        bad[15] ^= 1;
        let mut v = <GMAC as NonceMACMode<P, GCM_NONCE_LEN, 16>>::verify_init(state, nonce);
        for piece in pieces(data, split) {
            v.do_update(piece);
        }
        assert!(v.do_verify_final(&bad).is_err(), "{ctx} a changed tag must be refused");
    }
}

/// The large messages under the large families and the short ones under every two- and
/// three-way split, over `P`, against the reference over `R`. Returns the transcript of the
/// reference's tags.
fn split_runs<const K: usize, R, P>(seed: u64) -> Vec<u8>
where
    R: ElectronicCodeBook<K, 16>,
    P: ElectronicCodeBook<K, 16>,
    GMAC: NonceMACMode<R, GCM_NONCE_LEN, 16> + NonceMACMode<P, GCM_NONCE_LEN, 16>,
{
    let mut rng = Lcg(seed);
    let key =
        KeyMaterial::<K>::from_bytes_as_type(&rng.bytes(K), KeyType::SymmetricCipherKey).unwrap();
    let strength = SecurityStrength::from_bytes(K);
    let ref_state = <GMAC as Mode<R>>::key_state(R::new(&key).unwrap(), strength);
    let state = <GMAC as Mode<P>>::key_state(P::new(&key).unwrap(), strength);
    let nonce: Nonce = rng.bytes(GCM_NONCE_LEN).try_into().unwrap();
    let name = core::any::type_name::<P>();
    let mut transcript = Vec::new();
    for len in [131072, 131079] {
        let data = rng.bytes(len);
        let mut g =
            <GMAC as NonceMACMode<R, GCM_NONCE_LEN, 16>>::generate_init_nonce(&ref_state, &nonce);
        g.do_update(&data);
        let tag = g.do_final();
        record(&mut transcript, &tag);
        let splits = split_input::large(len, seed ^ len as u64, 32);
        run::<P>(&state, &format!("{name} len={len}"), &nonce, &data, &tag, &splits);
    }
    for len in 0..=64 {
        let data = rng.bytes(len);
        let mut g =
            <GMAC as NonceMACMode<R, GCM_NONCE_LEN, 16>>::generate_init_nonce(&ref_state, &nonce);
        g.do_update(&data);
        let tag = g.do_final();
        record(&mut transcript, &tag);
        let mut splits = split_input::two_way(len);
        if len <= 33 {
            splits.extend(split_input::three_way(len));
        }
        run::<P>(&state, &format!("{name} len={len}"), &nonce, &data, &tag, &splits);
    }
    transcript
}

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
/// (`common/engine_pins.rs`).
const PINS: &[(&str, &str)] = &[
    ("split_input_aes128", "b7e86a0f6b978767e9c92b2890a4b716c3df46a95f10057f083ef2bfffb1d175"),
    ("split_input_aes192", "1777e2b5d40942a49b8de5caf802121227ece87d8cda8b3ce299f27dcf2604f9"),
    ("split_input_aes256", "78407ee81592e92b662bd323fb804fe52628af7412dc43fc9fac9d160e585bbd"),
];

#[test]
fn split_input_aes128() {
    let transcript = split_runs::<16, Ref128, Def128>(0x6a09_e667_f3bc_c908);
    check_pin("split_input_aes128", PINS, &transcript);
}

#[test]
fn split_input_aes192() {
    let transcript = split_runs::<24, Ref192, Def192>(0xbb67_ae85_84ca_a73b);
    check_pin("split_input_aes192", PINS, &transcript);
}

#[test]
fn split_input_aes256() {
    let transcript = split_runs::<32, Ref256, Def256>(0x3c6e_f372_fe94_f82b);
    check_pin("split_input_aes256", PINS, &transcript);
}
