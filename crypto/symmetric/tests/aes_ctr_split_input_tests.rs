//! AES-CTR fed in pieces: every way of cutting the input that the families in
//! `common/split_input.rs` list must give, byte for byte, the output of the whole message in one
//! call on a worker over the `Bitsliced` engine, in both directions. The default engine's workers
//! (on AArch64 or x86-64 with `asm`, the counter kernels in the `asm` module, which make the
//! counter blocks in registers) are fed a 131072-byte and a 131079-byte message under the large
//! families, and every length 0..=64 under every two-way split and 0..=33 under every three-way
//! split, through `do_encrypt_out`, `do_encrypt_inplace` and `do_decrypt_inplace`; the messages
//! start at counter 0 and, through `seek`, near the top of the 32-bit counter field, so pieces
//! cross the kernel's passes at every alignment and end at the last counter the field holds.
//!
//! The reference is pinned to the CTR vectors by `aes_ctr_vector_tests.rs` and the BC Java and
//! bc-test-data suites, which run the same `Bitsliced` route.

// With `fips`, a key on `Bitsliced` is refused in a process that runs AES on the CPU's
// instructions (`aes_fips_named_engine_tests.rs`), so this comparison is built without it, as
// `cargo test -p bouncycastle-symmetric` builds the crate.
#![cfg(not(feature = "fips"))]

#[path = "common/split_input.rs"]
#[allow(dead_code, reason = "CTR has no tag, so the tag hold-back splits go unused")]
mod split_input;

use bouncycastle_core::hazmat::{
    ElectronicCodeBook, Mode, SymmetricDecryptMode, SymmetricEncryptMode,
};
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{
    SeekableStreamCipher, StreamCipherDecryptor, StreamCipherEncryptor, SymmetricCipherEncryptor,
};
use bouncycastle_symmetric::aes::hazmat::AESInternal;
use bouncycastle_symmetric::aes::hazmat::engine::{Bitsliced, DefaultEngine};
use bouncycastle_symmetric::aes::{AES128Params, AES192Params, AES256Params};
use bouncycastle_symmetric::modes::{CTR, CTR_NONCE_LEN, CTRWorker, ModeNames};
use bouncycastle_symmetric::{Decrypting, Encrypting};
use split_input::{Lcg, Split, first_difference, pieces};

type Nonce = [u8; CTR_NONCE_LEN];

/// Blocks from the top of the 32-bit counter field at which the second set of runs starts: the
/// last block of the longest message is the last counter the field holds.
const NEAR_TOP: u64 = (1 << 32) - 131079_u64.div_ceil(16);

/// The whole message in one call on a worker over `R`, starting at block `start`.
fn reference<const K: usize, R>(
    state: &<CTR as Mode<R>>::KeyState,
    nonce: &Nonce,
    start: u64,
    pt: &[u8],
) -> Vec<u8>
where
    R: ElectronicCodeBook<K, 16> + ModeNames + Clone,
{
    let mut enc =
        <CTR as SymmetricEncryptMode<R, K, CTR_NONCE_LEN, 0>>::encrypt_init_nonce(state, nonce);
    enc.seek_to(start * 16).unwrap();
    let mut out = pt.to_vec();
    enc.do_encrypt_inplace(&mut out).unwrap();
    out
}

/// Fails with the context, direction, split and first differing offset.
fn check(ctx: &str, direction: &str, split: &Split, got: &[u8], want: &[u8]) {
    if let Some(at) = first_difference(got, want) {
        panic!(
            "{ctx} {direction} {} {:?}: output differs at offset {at} (lengths {} and {})",
            split.family,
            split.pieces,
            got.len(),
            want.len()
        );
    }
}

fn run<const K: usize, P>(
    state: &<CTR as Mode<P>>::KeyState,
    ctx: &str,
    nonce: &Nonce,
    start: u64,
    pt: &[u8],
    ct: &[u8],
    splits: &[Split],
) where
    P: ElectronicCodeBook<K, 16> + ModeNames + Clone,
{
    for split in splits {
        // Out of place, each call's output checked against what the out-len method promised.
        let mut enc: CTRWorker<'_, P, Encrypting, 16, CTR_NONCE_LEN> =
            <CTR as SymmetricEncryptMode<P, K, CTR_NONCE_LEN, 0>>::encrypt_init_nonce(state, nonce);
        enc.seek_to(start * 16).unwrap();
        let mut out = Vec::with_capacity(pt.len());
        for piece in pieces(pt, split) {
            let promised = enc.do_encrypt_out_len(piece.len());
            let mut buf = vec![0u8; promised + 32];
            let written = enc.do_encrypt_out(piece, &mut buf).unwrap();
            assert_eq!(
                written, promised,
                "{ctx} encrypt-out {} {:?}: count",
                split.family, split.pieces
            );
            out.extend_from_slice(&buf[..written]);
        }
        check(ctx, "encrypt-out", split, &out, ct);

        // In place.
        let mut enc: CTRWorker<'_, P, Encrypting, 16, CTR_NONCE_LEN> =
            <CTR as SymmetricEncryptMode<P, K, CTR_NONCE_LEN, 0>>::encrypt_init_nonce(state, nonce);
        enc.seek_to(start * 16).unwrap();
        let mut buf = pt.to_vec();
        let mut at = 0;
        for &n in &split.pieces {
            assert_eq!(enc.do_encrypt_inplace(&mut buf[at..at + n]).unwrap(), n);
            at += n;
        }
        check(ctx, "encrypt-inplace", split, &buf, ct);

        // Decryption in place.
        let mut dec: CTRWorker<'_, P, Decrypting, 16, CTR_NONCE_LEN> =
            <CTR as SymmetricDecryptMode<P, K, CTR_NONCE_LEN, 0>>::decrypt_init(state, nonce);
        dec.seek_to(start * 16).unwrap();
        let mut at = 0;
        for &n in &split.pieces {
            assert_eq!(dec.do_decrypt_inplace(&mut buf[at..at + n]).unwrap(), n);
            at += n;
        }
        check(ctx, "decrypt-inplace", split, &buf, pt);
    }
}

fn split_runs<const K: usize, R, P>(seed: u64)
where
    R: ElectronicCodeBook<K, 16> + ModeNames + Clone,
    P: ElectronicCodeBook<K, 16> + ModeNames + Clone,
{
    let mut rng = Lcg(seed);
    let key =
        KeyMaterial::<K>::from_bytes_as_type(&rng.bytes(K), KeyType::SymmetricCipherKey).unwrap();
    let strength = SecurityStrength::from_bytes(K);
    let ref_state = <CTR as Mode<R>>::key_state(R::new(&key).unwrap(), strength);
    let state = <CTR as Mode<P>>::key_state(P::new(&key).unwrap(), strength);
    let nonce: Nonce = rng.bytes(CTR_NONCE_LEN).try_into().unwrap();
    let name = core::any::type_name::<P>();
    for start in [0, NEAR_TOP] {
        for len in [131072, 131079] {
            let pt = rng.bytes(len);
            let ct = reference::<K, R>(&ref_state, &nonce, start, &pt);
            let splits = split_input::large(len, seed ^ len as u64, 32);
            run::<K, P>(
                &state,
                &format!("{name} len={len} start={start}"),
                &nonce,
                start,
                &pt,
                &ct,
                &splits,
            );
        }
        for len in 0..=64 {
            let pt = rng.bytes(len);
            let ct = reference::<K, R>(&ref_state, &nonce, start, &pt);
            let mut splits = split_input::two_way(len);
            if len <= 33 {
                splits.extend(split_input::three_way(len));
            }
            run::<K, P>(
                &state,
                &format!("{name} len={len} start={start}"),
                &nonce,
                start,
                &pt,
                &ct,
                &splits,
            );
        }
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
    split_runs::<16, Ref128, Def128>(0x3c6e_f372_fe94_f82b);
}

#[test]
fn split_input_aes192() {
    split_runs::<24, Ref192, Def192>(0xa54f_f53a_5f1d_36f1);
}

#[test]
fn split_input_aes256() {
    split_runs::<32, Ref256, Def256>(0x510e_527f_ade6_82d1);
}
