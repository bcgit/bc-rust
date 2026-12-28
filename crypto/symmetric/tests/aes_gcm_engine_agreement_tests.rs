//! GCM over `Bitsliced`, the portable reference, against GCM over the default engine on this
//! target (see `aes_hardware_agreement_tests.rs`), on the same keys, nonces, AAD and plaintext,
//! demanding byte-identical ciphertext and tags and the same tag-check verdicts.
//!
//! What this pins is the AES half of GCM and the fused loops: the counter-mode keystream and the
//! hash subkey `H = CIPH_K(0^128)` come from the engine under test, and over the default engine
//! on these builds GCM runs its whole groups through the `asm` module's fused AES-CTR and GHASH
//! kernels, eight blocks then four, while over `Bitsliced` it takes the separate CTR and GHASH
//! steps. Every plaintext length 0..=300, and a spread up to 256 KiB, with no AAD and with AAD,
//! fed whole, a byte at a time (up to 300), in random pieces and in pieces of odd sizes that
//! straddle the 64- and 128-byte group boundaries, cross every transition between the 8-, 4-, 2-
//! and 1-block paths and the partial blocks around them. The in-place single-shot calls
//! (`encrypt_detached_inplace_nonce`, `decrypt_detached_inplace`), which over the default engine
//! take a path of their own, are held to the same ciphertext and tag, and on a failed tag check
//! to the same error with the buffer zeroized. What it does not pin is GHASH itself: the
//! multiplier is chosen in GCM's `ghash` module independently of the AES engine, so on these
//! builds both sides multiply on the CPU's instructions. The GHASH kernel is pinned against the
//! portable multiplier by the `mul`-level tests in that module and end to end by the ACVP,
//! Wycheproof and BC Java suites here.
//!
//! The engine is named through the permutation, `AESInternal<P, Bitsliced<P>>`, and the GCM key
//! state and workers are made through the hazmat mode traits, since a key object such as
//! `AES128Key<GCM>` always runs the default engine. Every key, nonce, AAD, plaintext, chunking,
//! split and corrupted bit comes from a seeded xorshift generator, and each failure message
//! carries the seed and the lengths, so a failure reproduces from the source alone.

// With `fips`, a key on `Bitsliced` is refused in a process that runs AES on the CPU's
// instructions (`aes_fips_named_engine_tests.rs`), so this comparison is built without it, as
// `cargo test -p bouncycastle-symmetric` builds the crate.
#![cfg(not(feature = "fips"))]
// What this proves depends on the build, all with the `asm` feature (without it the file compiles
// to nothing):
// * the instructions declared (`aes`; on x86-64 `aes`, `pclmulqdq` and `sse4.1`): `Hardware`
//   against `Bitsliced`.
// * not declared, on AArch64 Linux, Android, macOS, iOS or Windows or on x86-64: `Detected`
//   against `Bitsliced`. On a CPU with the instructions that is `Hardware` again; on one
//   without, `Detected` runs `Bitsliced`, so the test compares `Bitsliced` with itself and proves
//   nothing about the fallback beyond that it runs.
// * any other target: the gate is false and the file compiles to nothing.
#![cfg(all(
    feature = "asm",
    any(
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
    )
))]

use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_core::hazmat::{
    AEADDecryptMode, AEADEncryptMode, AEADInPlaceDecryptMode, AEADInPlaceEncryptMode,
    ElectronicCodeBook, Mode,
};
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{
    AEADCipherDecryptor, AEADCipherEncryptor, SymmetricCipherDecryptor, SymmetricCipherEncryptor,
};
use bouncycastle_symmetric::aes::hazmat::AESInternal;
use bouncycastle_symmetric::aes::hazmat::engine::{Bitsliced, DefaultEngine};
use bouncycastle_symmetric::aes::{AES128Params, AES192Params, AES256Params};
use bouncycastle_symmetric::modes::{GCM, GCM_NONCE_LEN};

const TAG_LEN: usize = 16;
type Tag = [u8; TAG_LEN];

/// The xorshift64 generator the GHASH tests in GCM's `ghash` module use: deterministic from its
/// seed, which must be nonzero.
struct Lcg(u64);

impl Lcg {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next_u64() as u8).collect()
    }

    /// A draw from `0..bound`; `bound` is small, so the modulo bias is irrelevant here.
    fn below(&mut self, bound: usize) -> usize {
        (self.next_u64() % bound as u64) as usize
    }
}

/// How a message is handed to a streaming worker.
#[derive(Clone, Copy, Debug)]
enum Feed {
    Whole,
    Bytewise,
    RandomChunks,
    /// Pieces cycling through odd sizes either side of the 64- and 128-byte groups.
    OddChunks,
}

/// The piece sizes `Feed::OddChunks` cycles through.
const ODD_SIZES: [usize; 8] = [1, 15, 17, 63, 65, 127, 129, 131];

/// Splits `data` into the pieces `feed` calls for. Random chunks are 1 to 40 bytes, so a chunk
/// can end inside a block, on a block boundary, or past a four-block run.
fn pieces<'a>(rng: &mut Lcg, data: &'a [u8], feed: Feed) -> Vec<&'a [u8]> {
    match feed {
        Feed::Whole => vec![data],
        Feed::Bytewise => data.chunks(1).collect(),
        Feed::RandomChunks => {
            let mut out = Vec::new();
            let mut rest = data;
            while !rest.is_empty() {
                let take = (1 + rng.below(40)).min(rest.len());
                let (head, tail) = rest.split_at(take);
                out.push(head);
                rest = tail;
            }
            out
        }
        Feed::OddChunks => {
            let mut out = Vec::new();
            let mut rest = data;
            let mut i = 0;
            while !rest.is_empty() {
                let take = ODD_SIZES[i % ODD_SIZES.len()].min(rest.len());
                let (head, tail) = rest.split_at(take);
                out.push(head);
                rest = tail;
                i += 1;
            }
            out
        }
    }
}

/// Encrypts `pt` under `state` and `nonce`, giving `aad` and `pt` to the encryptor in the pieces
/// `feed` calls for, and returns the ciphertext and the detached tag.
fn encrypt<const K: usize, P>(
    rng: &mut Lcg,
    state: &<GCM as Mode<P>>::KeyState,
    nonce: &[u8; GCM_NONCE_LEN],
    aad: &[u8],
    pt: &[u8],
    feed: Feed,
) -> (Vec<u8>, Tag)
where
    GCM: AEADEncryptMode<P, K, GCM_NONCE_LEN, TAG_LEN, TAG_LEN>,
{
    let mut enc =
        <GCM as AEADEncryptMode<P, K, GCM_NONCE_LEN, TAG_LEN, TAG_LEN>>::encrypt_init_nonce(
            state, nonce,
        );
    for piece in pieces(rng, aad, feed) {
        enc.do_update_aad(piece).unwrap();
    }
    let mut ct = Vec::with_capacity(pt.len());
    for piece in pieces(rng, pt, feed) {
        let mut out = vec![0u8; enc.do_encrypt_out_len(piece.len())];
        let written = enc.do_encrypt_out(piece, &mut out).unwrap();
        ct.extend_from_slice(&out[..written]);
    }
    let (last, tag) = enc.do_encrypt_final_detached().unwrap();
    ct.extend_from_slice(&last);
    (ct, tag)
}

/// Decrypts `ct` under `state`, `nonce` and the detached `tag`, giving the ciphertext to the
/// decryptor split at `splits` (sorted offsets into `ct`). Returns the plaintext, or the error
/// from the final tag check.
fn decrypt<const K: usize, P>(
    state: &<GCM as Mode<P>>::KeyState,
    nonce: &[u8; GCM_NONCE_LEN],
    aad: &[u8],
    ct: &[u8],
    tag: &Tag,
    splits: &[usize],
) -> Result<Vec<u8>, SymmetricCipherError>
where
    GCM: AEADDecryptMode<P, K, GCM_NONCE_LEN, TAG_LEN, TAG_LEN>,
{
    let mut dec =
        <GCM as AEADDecryptMode<P, K, GCM_NONCE_LEN, TAG_LEN, TAG_LEN>>::decrypt_init(state, nonce);
    dec.do_update_aad(aad).unwrap();
    let mut pt = Vec::with_capacity(ct.len());
    let mut start = 0;
    for &end in splits.iter().chain(core::iter::once(&ct.len())) {
        let piece = &ct[start..end];
        let mut out = vec![0u8; dec.do_decrypt_out_len(piece.len())];
        let written = dec.do_decrypt_out(piece, &mut out).unwrap();
        pt.extend_from_slice(&out[..written]);
        start = end;
    }
    let last = dec.do_decrypt_final_detached(tag)?;
    pt.extend_from_slice(&last);
    Ok(pt)
}

/// The single-shot encryption in place: the ciphertext and the detached tag.
fn encrypt_single<const K: usize, P>(
    state: &<GCM as Mode<P>>::KeyState,
    nonce: &[u8; GCM_NONCE_LEN],
    aad: &[u8],
    pt: &[u8],
) -> (Vec<u8>, Tag)
where
    GCM: AEADInPlaceEncryptMode<P, K, GCM_NONCE_LEN, TAG_LEN>,
{
    let mut buf = pt.to_vec();
    let (written, tag) =
        <GCM as AEADInPlaceEncryptMode<P, K, GCM_NONCE_LEN, TAG_LEN>>::encrypt_detached_inplace_nonce(
            state, nonce, aad, &mut buf,
        )
        .unwrap();
    assert_eq!(written, pt.len());
    (buf, tag)
}

/// The single-shot decryption in place. On an error the buffer must be all zero.
fn decrypt_single<const K: usize, P>(
    state: &<GCM as Mode<P>>::KeyState,
    nonce: &[u8; GCM_NONCE_LEN],
    aad: &[u8],
    ct: &[u8],
    tag: &Tag,
) -> Result<Vec<u8>, SymmetricCipherError>
where
    GCM: AEADInPlaceDecryptMode<P, K, GCM_NONCE_LEN, TAG_LEN>,
{
    let mut buf = ct.to_vec();
    match <GCM as AEADInPlaceDecryptMode<P, K, GCM_NONCE_LEN, TAG_LEN>>::decrypt_detached_inplace(
        state, nonce, aad, &mut buf, tag,
    ) {
        Ok(written) => {
            assert_eq!(written, ct.len());
            Ok(buf)
        }
        Err(e) => {
            assert!(buf.iter().all(|&b| b == 0), "a failed single-shot decrypt must zeroize");
            Err(e)
        }
    }
}

/// Up to three sorted split points in `0..=len`, so a decrypt can be split anywhere, including at
/// the ends.
fn random_splits(rng: &mut Lcg, len: usize) -> Vec<usize> {
    let mut splits: Vec<usize> = (0..rng.below(4)).map(|_| rng.below(len + 1)).collect();
    splits.sort_unstable();
    splits
}

/// Plaintext lengths: every one in 0..=300, then a spread to 256 KiB, each a whole number of
/// eight-block groups or just past one.
fn lengths() -> Vec<usize> {
    (0..=300).chain([511, 1024, 1031, 4096, 4111, 65536, 65543, 262_144]).collect()
}

/// For every plaintext length of [`lengths`], once with no AAD and once with AAD whose length
/// walks 1..=200 over the sweep, runs GCM over engine `A` and engine `B` on one key, nonce, AAD and
/// plaintext drawn from `Lcg(seed)`, through every feeding, and demands identical output,
/// agreeing decryption with the ciphertext split at random points, and that a one-bit change to
/// the ciphertext or the tag fails on both.
fn agree<const K: usize, A, B>(seed: u64)
where
    A: ElectronicCodeBook<K, 16>,
    B: ElectronicCodeBook<K, 16>,
    GCM: AEADEncryptMode<A, K, GCM_NONCE_LEN, TAG_LEN, TAG_LEN>
        + AEADDecryptMode<A, K, GCM_NONCE_LEN, TAG_LEN, TAG_LEN>
        + AEADEncryptMode<B, K, GCM_NONCE_LEN, TAG_LEN, TAG_LEN>
        + AEADDecryptMode<B, K, GCM_NONCE_LEN, TAG_LEN, TAG_LEN>
        + AEADInPlaceEncryptMode<A, K, GCM_NONCE_LEN, TAG_LEN>
        + AEADInPlaceDecryptMode<A, K, GCM_NONCE_LEN, TAG_LEN>
        + AEADInPlaceEncryptMode<B, K, GCM_NONCE_LEN, TAG_LEN>
        + AEADInPlaceDecryptMode<B, K, GCM_NONCE_LEN, TAG_LEN>,
{
    let rng = &mut Lcg(seed);
    for (n, pt_len) in lengths().into_iter().enumerate() {
        for aad_len in [0, 1 + (n * 7) % 200] {
            let key_bytes = rng.bytes(K);
            let key = KeyMaterial::<K>::from_bytes_as_type(&key_bytes, KeyType::SymmetricCipherKey)
                .unwrap();
            let strength = SecurityStrength::from_bytes(K);
            let state_a = <GCM as Mode<A>>::key_state(A::new(&key).unwrap(), strength);
            let state_b = <GCM as Mode<B>>::key_state(B::new(&key).unwrap(), strength);
            let nonce: [u8; GCM_NONCE_LEN] = rng.bytes(GCM_NONCE_LEN).try_into().unwrap();
            let aad = rng.bytes(aad_len);
            let pt = rng.bytes(pt_len);
            let ctx = format!("seed={seed:#018x} K={K} pt_len={pt_len} aad_len={aad_len}");

            let (ct, tag) = encrypt::<K, A>(rng, &state_a, &nonce, &aad, &pt, Feed::Whole);
            assert_eq!(ct.len(), pt_len, "{ctx}: ciphertext length");
            let feeds: &[Feed] = if pt_len <= 300 {
                &[Feed::Whole, Feed::Bytewise, Feed::RandomChunks, Feed::OddChunks]
            } else {
                &[Feed::Whole, Feed::RandomChunks, Feed::OddChunks]
            };
            for &feed in feeds {
                let (ct_b, tag_b) = encrypt::<K, B>(rng, &state_b, &nonce, &aad, &pt, feed);
                assert_eq!(ct_b, ct, "{ctx} {feed:?}: ciphertext differs between engines");
                assert_eq!(tag_b, tag, "{ctx} {feed:?}: tag differs between engines");
            }

            for (who, (ct_s, tag_s)) in [
                ("A", encrypt_single::<K, A>(&state_a, &nonce, &aad, &pt)),
                ("B", encrypt_single::<K, B>(&state_b, &nonce, &aad, &pt)),
            ] {
                assert_eq!(ct_s, ct, "{ctx}: single-shot ciphertext on engine {who}");
                assert_eq!(tag_s, tag, "{ctx}: single-shot tag on engine {who}");
            }
            assert_eq!(
                decrypt_single::<K, A>(&state_a, &nonce, &aad, &ct, &tag).as_deref(),
                Ok(&pt[..])
            );
            assert_eq!(
                decrypt_single::<K, B>(&state_b, &nonce, &aad, &ct, &tag).as_deref(),
                Ok(&pt[..])
            );

            let splits = random_splits(rng, ct.len());
            let pt_a = decrypt::<K, A>(&state_a, &nonce, &aad, &ct, &tag, &splits);
            let pt_b = decrypt::<K, B>(&state_b, &nonce, &aad, &ct, &tag, &splits);
            assert_eq!(pt_a.as_deref(), Ok(&pt[..]), "{ctx} splits={splits:?}: engine A decrypt");
            assert_eq!(pt_b.as_deref(), Ok(&pt[..]), "{ctx} splits={splits:?}: engine B decrypt");

            let mut bad_tag = tag;
            bad_tag[rng.below(TAG_LEN)] ^= 1 << rng.below(8);
            let mut bad = vec![
                decrypt::<K, A>(&state_a, &nonce, &aad, &ct, &bad_tag, &splits),
                decrypt::<K, B>(&state_b, &nonce, &aad, &ct, &bad_tag, &splits),
                decrypt_single::<K, A>(&state_a, &nonce, &aad, &ct, &bad_tag),
                decrypt_single::<K, B>(&state_b, &nonce, &aad, &ct, &bad_tag),
            ];
            if !ct.is_empty() {
                let mut bad_ct = ct.clone();
                bad_ct[rng.below(ct.len())] ^= 1 << rng.below(8);
                bad.push(decrypt::<K, A>(&state_a, &nonce, &aad, &bad_ct, &tag, &splits));
                bad.push(decrypt::<K, B>(&state_b, &nonce, &aad, &bad_ct, &tag, &splits));
                bad.push(decrypt_single::<K, A>(&state_a, &nonce, &aad, &bad_ct, &tag));
                bad.push(decrypt_single::<K, B>(&state_b, &nonce, &aad, &bad_ct, &tag));
            }
            for result in bad {
                assert_eq!(
                    result,
                    Err(SymmetricCipherError::AEADTagCheckFailed),
                    "{ctx}: a one-bit change must fail the tag check on both engines"
                );
            }
        }
    }
}

#[test]
fn gcm_agrees_across_engines_for_aes128() {
    agree::<
        16,
        AESInternal<AES128Params, Bitsliced<AES128Params>>,
        AESInternal<AES128Params, DefaultEngine<AES128Params>>,
    >(0x6a09_e667_f3bc_c908);
}

#[test]
fn gcm_agrees_across_engines_for_aes192() {
    agree::<
        24,
        AESInternal<AES192Params, Bitsliced<AES192Params>>,
        AESInternal<AES192Params, DefaultEngine<AES192Params>>,
    >(0xbb67_ae85_84ca_a73b);
}

#[test]
fn gcm_agrees_across_engines_for_aes256() {
    agree::<
        32,
        AESInternal<AES256Params, Bitsliced<AES256Params>>,
        AESInternal<AES256Params, DefaultEngine<AES256Params>>,
    >(0x3c6e_f372_fe94_f82b);
}
