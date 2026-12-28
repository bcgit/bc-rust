//! AES-GMAC fed in pieces: every way of cutting the input that the families in
//! `common/split_input.rs` list must give the tag of the whole input in one call on a GMAC
//! generator over the `Bitsliced` engine, and the verifier fed the same way must accept that tag
//! and refuse it with one bit changed. The default engine's workers (on AArch64 or x86-64 with
//! `asm`, the hash-only GHASH kernels: eight blocks to a reduction on AArch64, sixteen on x86-64's
//! AVX-512 tier, four on its AES-NI one) are fed a 131072-byte and a 131079-byte input under the
//! large families, and every length 0..=64 under every two-way split and 0..=33 under every
//! three-way split. The reference route is pinned to the GMAC vectors by `aes_gmac_wycheproof.rs`
//! and `aes_gmac_bc-test-data.rs`.

// With `fips`, a key on `Bitsliced` is refused in a process that runs AES on the CPU's
// instructions (`aes_fips_named_engine_tests.rs`), so this comparison is built without it, as
// `cargo test -p bouncycastle-symmetric` builds the crate.
#![cfg(not(feature = "fips"))]

#[path = "common/split_input.rs"]
#[allow(dead_code, reason = "GMAC has no held-back tag, so the tag hold-back splits go unused")]
mod split_input;

use bouncycastle_core::hazmat::{ElectronicCodeBook, Mode, NonceMACMode};
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{MACGenerator, MACVerifier};
use bouncycastle_symmetric::aes::hazmat::AESInternal;
use bouncycastle_symmetric::aes::hazmat::engine::{Bitsliced, DefaultEngine};
use bouncycastle_symmetric::aes::{AES128Params, AES192Params, AES256Params};
use bouncycastle_symmetric::modes::{GCM_NONCE_LEN, GMAC};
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

fn split_runs<const K: usize, R, P>(seed: u64)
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
    for len in [131072, 131079] {
        let data = rng.bytes(len);
        let mut g =
            <GMAC as NonceMACMode<R, GCM_NONCE_LEN, 16>>::generate_init_nonce(&ref_state, &nonce);
        g.do_update(&data);
        let tag = g.do_final();
        let splits = split_input::large(len, seed ^ len as u64, 32);
        run::<P>(&state, &format!("{name} len={len}"), &nonce, &data, &tag, &splits);
    }
    for len in 0..=64 {
        let data = rng.bytes(len);
        let mut g =
            <GMAC as NonceMACMode<R, GCM_NONCE_LEN, 16>>::generate_init_nonce(&ref_state, &nonce);
        g.do_update(&data);
        let tag = g.do_final();
        let mut splits = split_input::two_way(len);
        if len <= 33 {
            splits.extend(split_input::three_way(len));
        }
        run::<P>(&state, &format!("{name} len={len}"), &nonce, &data, &tag, &splits);
    }
}

type Ref128 = AESInternal<AES128Params, Bitsliced<AES128Params>>;
type Def128 = AESInternal<AES128Params, DefaultEngine<AES128Params>>;
type Ref192 = AESInternal<AES192Params, Bitsliced<AES192Params>>;
type Def192 = AESInternal<AES192Params, DefaultEngine<AES192Params>>;
type Ref256 = AESInternal<AES256Params, Bitsliced<AES256Params>>;
type Def256 = AESInternal<AES256Params, DefaultEngine<AES256Params>>;

#[test]
fn split_input_aes128() {
    split_runs::<16, Ref128, Def128>(0x6a09_e667_f3bc_c908);
}

#[test]
fn split_input_aes192() {
    split_runs::<24, Ref192, Def192>(0xbb67_ae85_84ca_a73b);
}

#[test]
fn split_input_aes256() {
    split_runs::<32, Ref256, Def256>(0x3c6e_f372_fe94_f82b);
}
