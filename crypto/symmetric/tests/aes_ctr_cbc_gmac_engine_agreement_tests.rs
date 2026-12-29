//! CTR, CBC decryption and GMAC over the default engine against the portable one, `Bitsliced`,
//! as `aes_gcm_engine_agreement_tests` does for GCM. For each key size, one key, nonce or IV and
//! message per length from a seeded xorshift generator: every length 0..=300 and a spread to
//! 256 KiB; the lengths either side of one, four and eight blocks; and a 128 KiB message.
//!
//! On the default engine, each message is fed in pieces and must give the bytes the whole
//! message gives: whole, a byte at a time (up to 300 bytes), in random pieces, in odd sizes either
//! side of the four- and eight-block groups and in whole-block pieces; around one, four and eight
//! blocks, every two- and three-way split, empty pieces included; and the 128 KiB message under
//! `common/split_input.rs`'s large families. CTR is fed out of place and in place in both
//! directions; GMAC generated and verified, and a one-bit change to the tag refused; CBC
//! decryption through its whole-block worker (`CBC<Blocks>`, a block at a time and in runs) and
//! through the padded adapter, which takes pieces of any length: `CBC<NoPadding>` over random
//! ciphertext, refusing a ciphertext that is not whole blocks at the final call, and `CBC<PKCS7>`
//! over the encryption of padded plaintext, holding back the last block until the final call and
//! refusing bad padding, an empty ciphertext and one that is not whole blocks there. The key
//! types (`AES128Key<CTR>` and the rest) hand out these same workers (`framework/key.rs`), with
//! no buffering of their own.
//!
//! The comparison with the portable engine is of each mode's transcript, which the portable
//! engine computes from the whole messages, without the feedings. Without `fips` the two engines'
//! transcripts must be the same bytes; in every build the default engine's must hash to [`PINS`]
//! (`common/engine_pins.rs` has what a pin shows and how one is made). Correctness is anchored by
//! `aes_ctr_bc-test-data`, `aes_ctr_vector_tests` and `aes_ctr_bc_java_tests`,
//! `aes_cbc_bc-test-data`, `aes_sp800_38a_cbc_tests` and `aes_cbc_wycheproof`, and
//! `aes_gmac_bc-test-data` and `aes_gmac_wycheproof`, which run on the default engine.
//!
//! For GMAC the comparison with `Bitsliced` varies the AES engine only, a key over `Bitsliced`
//! hashing on the CPU's GHASH kernel where the process has one. The portable GHASH is tied in by
//! the pins and by `modes::gcm`'s `ghash::tests`, which hold each GHASH kernel to a bit-serial
//! reference.
//!
//! What "the default engine" is depends on the build: `Hardware` where the build declares the
//! AES instructions, `Detected` where it asks the CPU (`Hardware` on a CPU with them), and
//! `Bitsliced` without the `asm` feature or on another target, where the comparison is of the
//! portable engine with itself and only the pins say anything; so is it under
//! `BC_AES_ENGINE=portable`. Each test prints the engine type, the engine the process ran and
//! the time each side took.
//!
//! In a process whose engine is the portable one the feedings would compare that engine with
//! itself, so only the general feedings of the messages up to 136 bytes and the two-way splits
//! of the short lengths run there, and the test says so; `AES_AGREEMENT_FULL_FEEDS=1` runs them
//! all. That leaves no buffering untested: CBC decryption runs the same mode code over either
//! engine, the engine being only the block calls under it, and the route CTR and GMAC take over
//! the portable engine, which buffers for itself, is fed every split in every process by
//! `aes_ctr_split_input_tests` and `aes_gmac_split_input_tests`.

#![cfg(feature = "std")]

#[path = "common/split_input.rs"]
#[allow(dead_code, reason = "the tag hold-back splits are not used here")]
mod split_input;

#[path = "common/engine_pins.rs"]
#[allow(dead_code, reason = "`check_pin` is the split-input files'")]
mod engine_pins;

use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_core::hazmat::{
    BlockDecryptMode, BlockEncryptMode, ElectronicCodeBook, Mode, NonceMACMode,
    SymmetricDecryptMode, SymmetricEncryptMode,
};
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::traits::{
    BlockCipherDecryptor, BlockCipherEncryptor, MACGenerator, MACVerifier, StreamCipherDecryptor,
    StreamCipherEncryptor, SymmetricCipherDecryptor, SymmetricCipherEncryptor,
};
use bouncycastle_symmetric::aes::hazmat::AESInternal;
#[cfg(not(feature = "fips"))]
use bouncycastle_symmetric::aes::hazmat::engine::Bitsliced;
use bouncycastle_symmetric::aes::hazmat::engine::DefaultEngine;
use bouncycastle_symmetric::aes::{AES128Params, AES192Params, AES256Params};
use bouncycastle_symmetric::modes::{
    Blocks, CBC, CTR, CTR_NONCE_LEN, GCM_NONCE_LEN, GMAC, ModeNames,
};
use bouncycastle_symmetric::padding::{NoPadding, PKCS7};
use engine_pins::{LARGE, PRINT_PINS, SHORT, record};
use split_input::{Lcg, Split, first_difference, large, three_way, two_way};

/// The SHA-256 of each mode's transcript at each key size over the portable engine
/// (`common/engine_pins.rs`): for every message in order, its length as eight little-endian
/// bytes and then what the whole message gives. That is CTR's ciphertext, GMAC's tag and CBC
/// decryption's plaintext, and for `cbc-pkcs7` the ciphertext the test decrypts, which
/// `CBC<Blocks>` encryption made and which must decrypt to its plaintext.
const PINS: [(&str, u32, &str); 15] = [
    ("ctr", 128, "0e613a2526e956a0c3d524ac08ac9abe78d2c74ce5a965a13a0d161a42b1c39b"),
    ("ctr", 192, "60ffe5d94dfe7412de107cb60e4f3d7bb5d0b4d998999f5ebb0d4aedb49dda14"),
    ("ctr", 256, "24ade70a74e35b16b17bdaa943560467dcdf630f4249d8f256f62f30e60b9aad"),
    ("cbc-blocks", 128, "fab96dd5d327b11022b2c1f3d1d620150f3395dcd13ebac676e8095d4a935b2d"),
    ("cbc-blocks", 192, "9a9067161e014af9055f8361e4e1435a1c0c4a6a81a12dac731ea63bb2b9618d"),
    ("cbc-blocks", 256, "8a947ff628e7c83fc20a2174b920491186f49d1cef9374396e665b0e917ae170"),
    ("cbc-nopadding", 128, "9c8c255df4ae60e16b023db6bd7398c0e9e19b626ef171555e483625f44b8efd"),
    ("cbc-nopadding", 192, "5c1179e0830454fdac9171f873cc5c9916af790c2142ecf72b8f1cd9ff450883"),
    ("cbc-nopadding", 256, "0da8f257643d96959db91a34224d6924b6455f5b7c0c6945614d2fdd4f691e0a"),
    ("cbc-pkcs7", 128, "65e72cb0071ffefae066456864631ce5281d88cb84320f216e97f0b0e113fcc7"),
    ("cbc-pkcs7", 192, "1d307204f656ab68fede705e6548a591c3b4a42e87124b3d718e77c436f9970e"),
    ("cbc-pkcs7", 256, "88a625b62a0679b8b41f84f2ccab67ad30bc2fa5063f42ff0b6b73fdec9d6bc8"),
    ("gmac", 128, "f93352e758c69d96a873d0e55f0618cfa312c4541cbea680ee018876e69be8e8"),
    ("gmac", 192, "42fc4d481272cb1fb882a0ac98b32d3fbf543c66d5719e379ceaaa278418bb3a"),
    ("gmac", 256, "cf70bda861df00bb6b15c5bf7b36190cb462153fe5628a06d8c8ae04a89cfec2"),
];

const SEED_128: u64 = 0x9b05_688c_2b3e_6c1f;
const SEED_192: u64 = 0x1f83_d9ab_fb41_bd6b;
const SEED_256: u64 = 0x5be0_cd19_137e_2179;

/// Message lengths for CTR, GMAC and the padded CBC decryption: every one in 0..=300, then a
/// spread to 256 KiB, each a whole number of eight-block groups or just past one, then
/// [`SHORT`] again and [`LARGE`].
fn lengths() -> Vec<usize> {
    (0..=300)
        .chain([511, 1024, 1031, 4096, 4111, 65536, 65543, 262_144])
        .chain(SHORT)
        .chain([LARGE])
        .collect()
}

/// Block counts for `CBC<Blocks>`: every one up to 300 bytes, then a spread to 256 KiB.
fn block_counts() -> Vec<usize> {
    (0..=18).chain([32, 64, 65, 256, 257, 4096, 4097, 16384]).collect()
}

/// Where in [`lengths`] the [`SHORT`] lengths start: after 0..=300 and the eight of the spread.
const SHORT_AT: usize = 301 + 8;

/// The feedings for the `index`th message of [`lengths`], `len` bytes (more than the plaintext
/// for a padded ciphertext): the general feedings for every message, and for the messages of
/// [`SHORT`] and [`LARGE`] the exhaustive and the large families.
fn splits(seed: u64, index: usize, len: usize) -> Vec<Split> {
    engine_pins::splits(seed, index, len, |out, full| {
        if !full {
            if index >= SHORT_AT {
                out.extend(two_way(len));
            }
        } else if index == SHORT_AT + SHORT.len() {
            out.extend(large(len, seed ^ len as u64, 32));
        } else if index >= SHORT_AT {
            out.extend(two_way(len));
            out.extend(three_way(len));
        }
    })
}

/// The same feedings for `CBC<Blocks>`, in blocks.
fn block_splits(seed: u64, blocks: usize) -> Vec<Split> {
    let rng = &mut Lcg(seed ^ ((blocks as u64 + 1) << 32));
    let mut out = vec![
        Split { family: "whole", pieces: vec![blocks] },
        Split { family: "one block", pieces: vec![1; blocks] },
    ];
    let (mut random, mut rest) = (Vec::new(), blocks);
    while rest > 0 {
        let take = rng.between(1, 10).min(rest);
        random.push(take);
        rest -= take;
    }
    out.push(Split { family: "random", pieces: random });
    let (mut odd, mut rest, mut i) = (Vec::new(), blocks, 0);
    while rest > 0 {
        let take = [1, 3, 5, 7, 9, 15, 17][i % 7].min(rest);
        odd.push(take);
        rest -= take;
        i += 1;
    }
    out.push(Split { family: "odd", pieces: odd });
    out
}

fn same(ctx: &str, split: &Split, got: &[u8], want: &[u8]) {
    if let Some(at) = first_difference(got, want) {
        let shown: Vec<usize> = split.pieces.iter().copied().take(12).collect();
        panic!(
            "{ctx} {} {shown:?}{}: differs at offset {at} (lengths {} and {})",
            split.family,
            if split.pieces.len() > 12 { "..." } else { "" },
            got.len(),
            want.len()
        );
    }
}

/// A cipher key drawn from `rng`: the permutation takes one, whatever mode it is keyed for.
fn key<const K: usize>(rng: &mut Lcg) -> KeyMaterial<K> {
    KeyMaterial::<K>::from_bytes_as_type(&rng.bytes(K), KeyType::SymmetricCipherKey).unwrap()
}

/// The ciphertext `pt` gives under `state` and `nonce` in one call, out of place.
fn ctr_whole<const K: usize, P>(
    state: &<CTR as Mode<P>>::KeyState,
    nonce: &[u8; CTR_NONCE_LEN],
    pt: &[u8],
) -> Vec<u8>
where
    P: ElectronicCodeBook<K, 16> + ModeNames + Clone,
{
    let mut ct = vec![0u8; pt.len()];
    let mut enc =
        <CTR as SymmetricEncryptMode<P, K, CTR_NONCE_LEN, 0>>::encrypt_init_nonce(state, nonce);
    assert_eq!(enc.do_encrypt_out(pt, &mut ct).unwrap(), pt.len());
    ct
}

/// CTR fed by `split`: out of place and in place in both directions, each held to `ct` or `pt`.
fn ctr_fed<const K: usize, P>(
    ctx: &str,
    state: &<CTR as Mode<P>>::KeyState,
    nonce: &[u8; CTR_NONCE_LEN],
    pt: &[u8],
    ct: &[u8],
    split: &Split,
) where
    P: ElectronicCodeBook<K, 16> + ModeNames + Clone,
{
    let encryptor =
        || <CTR as SymmetricEncryptMode<P, K, CTR_NONCE_LEN, 0>>::encrypt_init_nonce(state, nonce);
    let decryptor =
        || <CTR as SymmetricDecryptMode<P, K, CTR_NONCE_LEN, 0>>::decrypt_init(state, nonce);

    let (mut enc, mut out, mut at) = (encryptor(), Vec::new(), 0);
    for &n in &split.pieces {
        let mut buf = vec![0u8; enc.do_encrypt_out_len(n)];
        let written = enc.do_encrypt_out(&pt[at..at + n], &mut buf).unwrap();
        out.extend_from_slice(&buf[..written]);
        at += n;
    }
    same(&format!("{ctx} encrypt out of place"), split, &out, ct);

    let (mut enc, mut buf, mut at) = (encryptor(), pt.to_vec(), 0);
    for &n in &split.pieces {
        assert_eq!(enc.do_encrypt_inplace(&mut buf[at..at + n]).unwrap(), n, "{ctx}");
        at += n;
    }
    same(&format!("{ctx} encrypt in place"), split, &buf, ct);

    let (mut dec, mut out, mut at) = (decryptor(), Vec::new(), 0);
    for &n in &split.pieces {
        let mut piece = vec![0u8; dec.do_decrypt_out_len(n)];
        let written = dec.do_decrypt_out(&ct[at..at + n], &mut piece).unwrap();
        out.extend_from_slice(&piece[..written]);
        at += n;
    }
    same(&format!("{ctx} decrypt out of place"), split, &out, pt);

    let (mut dec, mut buf, mut at) = (decryptor(), ct.to_vec(), 0);
    for &n in &split.pieces {
        assert_eq!(dec.do_decrypt_inplace(&mut buf[at..at + n]).unwrap(), n, "{ctx}");
        at += n;
    }
    same(&format!("{ctx} decrypt in place"), split, &buf, pt);
}

/// CTR over `P` for every length, the whole message's ciphertext recorded; with `feed`, every
/// feeding of [`splits`] held to it. Returns the transcript.
fn ctr<const K: usize, P>(seed: u64, feed: bool) -> Vec<u8>
where
    P: ElectronicCodeBook<K, 16> + ModeNames + Clone,
{
    let (rng, mut transcript) = (&mut Lcg(seed), Vec::new());
    let name = core::any::type_name::<P>();
    for (index, len) in lengths().into_iter().enumerate() {
        let state = <CTR as Mode<P>>::key_state(
            P::new(&key::<K>(rng)).unwrap(),
            SecurityStrength::from_bytes(K),
        );
        let nonce: [u8; CTR_NONCE_LEN] = rng.bytes(CTR_NONCE_LEN).try_into().unwrap();
        let pt = rng.bytes(len);
        let ct = ctr_whole::<K, P>(&state, &nonce, &pt);
        if feed {
            let ctx = format!("{name} CTR seed={seed:#018x} len={len}");
            for split in splits(seed, index, len) {
                ctr_fed::<K, P>(&ctx, &state, &nonce, &pt, &ct, &split);
            }
        }
        record(&mut transcript, &ct);
    }
    transcript
}

/// `CBC<Blocks>` decryption over `P` for every block count, of random ciphertext under a random
/// IV, the whole run recorded; with `feed`, every feeding of [`block_splits`] held to it.
fn cbc_blocks<const K: usize, P>(seed: u64, feed: bool) -> Vec<u8>
where
    P: ElectronicCodeBook<K, 16> + ModeNames + Clone,
{
    let (rng, mut transcript) = (&mut Lcg(seed), Vec::new());
    let name = core::any::type_name::<P>();
    for blocks in block_counts() {
        let state = <CBC<Blocks> as Mode<P>>::key_state(
            P::new(&key::<K>(rng)).unwrap(),
            SecurityStrength::from_bytes(K),
        );
        let iv: [u8; 16] = rng.bytes(16).try_into().unwrap();
        let ct: Vec<[u8; 16]> = (0..blocks).map(|_| rng.bytes(16).try_into().unwrap()).collect();
        let decryptor =
            || <CBC<Blocks> as BlockDecryptMode<P, K, 16, 16>>::decrypt_init(&state, &iv);
        let mut pt = ct.clone();
        assert_eq!(decryptor().do_decrypt_blocks_inplace(&mut pt).unwrap(), blocks * 16);
        if feed {
            let ctx = format!("{name} CBC<Blocks> decryption seed={seed:#018x} blocks={blocks}");
            for split in block_splits(seed, blocks) {
                let (mut dec, mut buf, mut at) = (decryptor(), ct.clone(), 0);
                for &n in &split.pieces {
                    assert_eq!(
                        dec.do_decrypt_blocks_inplace(&mut buf[at..at + n]).unwrap(),
                        n * 16
                    );
                    at += n;
                }
                same(&ctx, &split, buf.as_flattened(), pt.as_flattened());
            }
        }
        record(&mut transcript, pt.as_flattened());
    }
    transcript
}

/// Decrypts `ct` through the padded adapter over `P` fed by `split`, holding each call's output
/// to what `do_decrypt_out_len` promised, and returns what was released and the final call's
/// result.
fn padded_decrypt<const K: usize, P, Pad>(
    state: &<CBC<Pad> as Mode<P>>::KeyState,
    iv: &[u8; 16],
    ct: &[u8],
    split: &Split,
) -> (Vec<u8>, Result<Vec<u8>, SymmetricCipherError>)
where
    P: ElectronicCodeBook<K, 16> + ModeNames + Clone,
    CBC<Pad>: SymmetricDecryptMode<P, K, 16, 16>,
{
    let mut dec = <CBC<Pad> as SymmetricDecryptMode<P, K, 16, 16>>::decrypt_init(state, iv);
    let (mut out, mut at) = (Vec::new(), 0);
    for &n in &split.pieces {
        let promised = dec.do_decrypt_out_len(n);
        let mut buf = vec![0u8; promised];
        let written = dec.do_decrypt_out(&ct[at..at + n], &mut buf).unwrap();
        assert_eq!(written, promised, "{} {:?}: count", split.family, split.pieces);
        out.extend_from_slice(&buf[..written]);
        at += n;
    }
    let last = dec.do_decrypt_final().map(|last| last.to_vec());
    (out, last)
}

/// `CBC<NoPadding>` decryption over `P` through the padded adapter, of random ciphertext of
/// every length that is whole blocks, the whole message's plaintext recorded; with `feed`, every
/// feeding held to it, and a ciphertext one byte short or over refused at the final call.
fn cbc_no_padding<const K: usize, P>(seed: u64, feed: bool) -> Vec<u8>
where
    P: ElectronicCodeBook<K, 16> + ModeNames + Clone,
    CBC<NoPadding>: SymmetricDecryptMode<P, K, 16, 16>,
{
    let (rng, mut transcript) = (&mut Lcg(seed), Vec::new());
    let name = core::any::type_name::<P>();
    for (index, len) in lengths().into_iter().enumerate().filter(|(_, len)| len % 16 == 0) {
        let state = <CBC<NoPadding> as Mode<P>>::key_state(
            P::new(&key::<K>(rng)).unwrap(),
            SecurityStrength::from_bytes(K),
        );
        let iv: [u8; 16] = rng.bytes(16).try_into().unwrap();
        let ct = rng.bytes(len);
        let whole = Split { family: "whole", pieces: vec![len] };
        let (mut pt, last) = padded_decrypt::<K, P, NoPadding>(&state, &iv, &ct, &whole);
        pt.extend_from_slice(&last.unwrap());
        assert_eq!(pt.len(), len);
        if feed {
            let ctx = format!("{name} CBC<NoPadding> decryption seed={seed:#018x} len={len}");
            for split in splits(seed, index, len) {
                let (mut got, last) = padded_decrypt::<K, P, NoPadding>(&state, &iv, &ct, &split);
                got.extend_from_slice(&last.unwrap_or_else(|e| panic!("{ctx}: final {e:?}")));
                same(&ctx, &split, &got, &pt);
            }
            // From a generator of their own, as the feedings are, so that the messages drawn
            // do not depend on whether they are fed.
            let bad_rng = &mut Lcg(seed ^ ((index as u64 + 1) << 40));
            for bad in [len.saturating_sub(1), len + 1].into_iter().filter(|b| b % 16 != 0) {
                let ct = bad_rng.bytes(bad);
                for split in two_way(bad).into_iter().step_by(bad / 8 + 1) {
                    let (_, last) = padded_decrypt::<K, P, NoPadding>(&state, &iv, &ct, &split);
                    assert_eq!(
                        last,
                        Err(SymmetricCipherError::DataNotBlockAligned),
                        "{ctx}: {bad} bytes, {:?}, must be refused at the final call",
                        split.pieces
                    );
                }
            }
        }
        record(&mut transcript, &pt);
    }
    transcript
}

/// `CBC<PKCS7>` decryption over `P` through the padded adapter, of the `CBC<Blocks>` encryption
/// of each length's plaintext padded by hand, the ciphertext recorded; the whole message must
/// decrypt to the plaintext, and with `feed` every feeding too, and the padding made invalid, an
/// empty ciphertext and a ciphertext one byte short refused at the final call.
fn cbc_pkcs7<const K: usize, P>(seed: u64, feed: bool) -> Vec<u8>
where
    P: ElectronicCodeBook<K, 16> + ModeNames + Clone,
    CBC<PKCS7>: SymmetricDecryptMode<P, K, 16, 16>,
{
    let (rng, mut transcript) = (&mut Lcg(seed), Vec::new());
    let name = core::any::type_name::<P>();
    for (index, len) in lengths().into_iter().enumerate() {
        let strength = SecurityStrength::from_bytes(K);
        let perm = P::new(&key::<K>(rng)).unwrap();
        let state = <CBC<PKCS7> as Mode<P>>::key_state(perm.clone(), strength);
        let blocks_state = <CBC<Blocks> as Mode<P>>::key_state(perm, strength);
        let iv: [u8; 16] = rng.bytes(16).try_into().unwrap();
        let pt = rng.bytes(len);
        let pad = 16 - len % 16;
        let mut padded = pt.clone();
        padded.resize(len + pad, pad as u8);
        let (blocks, _) = padded.as_chunks_mut::<16>();
        let mut enc =
            <CBC<Blocks> as BlockEncryptMode<P, K, 16, 16>>::encrypt_init_nonce(&blocks_state, &iv);
        enc.do_encrypt_blocks_inplace(blocks).unwrap();
        let ct = padded;
        let ctx = format!("{name} CBC<PKCS7> decryption seed={seed:#018x} len={len}");
        let whole = Split { family: "whole", pieces: vec![ct.len()] };
        let (mut got, last) = padded_decrypt::<K, P, PKCS7>(&state, &iv, &ct, &whole);
        got.extend_from_slice(&last.unwrap_or_else(|e| panic!("{ctx}: final {e:?}")));
        same(&ctx, &whole, &got, &pt);
        if feed {
            for split in splits(seed, index, ct.len()) {
                let (mut got, last) = padded_decrypt::<K, P, PKCS7>(&state, &iv, &ct, &split);
                assert_eq!(got.len(), ct.len() - 16, "{ctx}: the last block must be held back");
                got.extend_from_slice(&last.unwrap_or_else(|e| panic!("{ctx}: final {e:?}")));
                same(&ctx, &split, &got, &pt);
            }
            // The last plaintext byte made 0, which no padding ends in, through the block (or
            // IV) before it.
            let n = ct.len();
            let (mut bad_ct, mut bad_iv) = (ct.clone(), iv);
            if n == 16 {
                bad_iv[15] ^= pad as u8;
            } else {
                bad_ct[n - 17] ^= pad as u8;
            }
            let (_, last) = padded_decrypt::<K, P, PKCS7>(&state, &bad_iv, &bad_ct, &whole);
            assert!(
                matches!(last, Err(SymmetricCipherError::PaddingError(_))),
                "{ctx}: bad padding must be refused, got {last:?}"
            );
            let short = Split { family: "short", pieces: vec![n - 1] };
            let (_, last) = padded_decrypt::<K, P, PKCS7>(&state, &iv, &ct[..n - 1], &short);
            assert_eq!(
                last,
                Err(SymmetricCipherError::DataNotBlockAligned),
                "{ctx}: one byte short"
            );
            if index == 0 {
                let empty = Split { family: "empty", pieces: vec![0, 0] };
                let (_, last) = padded_decrypt::<K, P, PKCS7>(&state, &iv, &[], &empty);
                assert_eq!(last, Err(SymmetricCipherError::DecryptionFailed), "{ctx}: empty");
            }
        }
        record(&mut transcript, &ct);
    }
    transcript
}

/// GMAC over `P` for every length, the whole message's tag recorded; with `feed`, every feeding
/// generated and verified, and the tag with one bit changed refused.
fn gmac<const K: usize, P>(seed: u64, feed: bool) -> Vec<u8>
where
    P: ElectronicCodeBook<K, 16> + ModeNames + Clone,
    GMAC: NonceMACMode<P, GCM_NONCE_LEN, 16>,
{
    let (rng, mut transcript) = (&mut Lcg(seed), Vec::new());
    let name = core::any::type_name::<P>();
    for (index, len) in lengths().into_iter().enumerate() {
        let state = <GMAC as Mode<P>>::key_state(
            P::new(&key::<K>(rng)).unwrap(),
            SecurityStrength::from_bytes(K),
        );
        let nonce: [u8; GCM_NONCE_LEN] = rng.bytes(GCM_NONCE_LEN).try_into().unwrap();
        let data = rng.bytes(len);
        let generator =
            || <GMAC as NonceMACMode<P, GCM_NONCE_LEN, 16>>::generate_init_nonce(&state, &nonce);
        let verifier = || <GMAC as NonceMACMode<P, GCM_NONCE_LEN, 16>>::verify_init(&state, &nonce);
        let mut g = generator();
        g.do_update(&data);
        let tag = g.do_final();
        if feed {
            let ctx = format!("{name} GMAC seed={seed:#018x} len={len}");
            for split in splits(seed, index, len) {
                let (mut g, mut v, mut at) = (generator(), verifier(), 0);
                for &n in &split.pieces {
                    g.do_update(&data[at..at + n]);
                    v.do_update(&data[at..at + n]);
                    at += n;
                }
                same(&format!("{ctx} tag"), &split, &g.do_final(), &tag);
                assert!(v.do_verify_final(&tag).is_ok(), "{ctx} {}: must verify", split.family);
            }
            let mut bad = tag;
            bad[index % 16] ^= 1 << (index % 8);
            let mut v = verifier();
            v.do_update(&data);
            assert!(v.do_verify_final(&bad).is_err(), "{ctx}: a changed tag must be refused");
        }
        record(&mut transcript, &tag);
    }
    transcript
}

/// Whether the default engine's side runs the feedings: not while the pins are being made, as
/// they do not change a transcript and over the portable engine take minutes.
fn feeding() -> bool {
    std::env::var(PRINT_PINS).is_err()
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

/// One test per mode and key size: the default engine fed every way, against the portable
/// engine's whole messages where the build allows a key on it, and against the pin.
macro_rules! agreement {
    ($test:ident, $mode:literal, $f:ident, $bits:literal, $k:literal, $def:ident, $ref:ident, $seed:ident) => {
        #[test]
        fn $test() {
            #[cfg(not(feature = "fips"))]
            let portable: Option<Box<dyn FnOnce() -> Vec<u8>>> =
                Some(Box::new(|| $f::<$k, $ref>($seed, false)));
            #[cfg(feature = "fips")]
            let portable: Option<Box<dyn FnOnce() -> Vec<u8>>> = None;
            let default = || $f::<$k, $def>($seed, feeding());
            engine_pins::compare(&PINS, &[], $mode, $bits, default, portable);
        }
    };
}

agreement!(ctr_aes128, "ctr", ctr, 128, 16, Def128, Ref128, SEED_128);
agreement!(ctr_aes192, "ctr", ctr, 192, 24, Def192, Ref192, SEED_192);
agreement!(ctr_aes256, "ctr", ctr, 256, 32, Def256, Ref256, SEED_256);
agreement!(cbc_blocks_aes128, "cbc-blocks", cbc_blocks, 128, 16, Def128, Ref128, SEED_128);
agreement!(cbc_blocks_aes192, "cbc-blocks", cbc_blocks, 192, 24, Def192, Ref192, SEED_192);
agreement!(cbc_blocks_aes256, "cbc-blocks", cbc_blocks, 256, 32, Def256, Ref256, SEED_256);
agreement!(
    cbc_no_padding_aes128, "cbc-nopadding", cbc_no_padding, 128, 16, Def128, Ref128, SEED_128
);
agreement!(
    cbc_no_padding_aes192, "cbc-nopadding", cbc_no_padding, 192, 24, Def192, Ref192, SEED_192
);
agreement!(
    cbc_no_padding_aes256, "cbc-nopadding", cbc_no_padding, 256, 32, Def256, Ref256, SEED_256
);
agreement!(cbc_pkcs7_aes128, "cbc-pkcs7", cbc_pkcs7, 128, 16, Def128, Ref128, SEED_128);
agreement!(cbc_pkcs7_aes192, "cbc-pkcs7", cbc_pkcs7, 192, 24, Def192, Ref192, SEED_192);
agreement!(cbc_pkcs7_aes256, "cbc-pkcs7", cbc_pkcs7, 256, 32, Def256, Ref256, SEED_256);
agreement!(gmac_aes128, "gmac", gmac, 128, 16, Def128, Ref128, SEED_128);
agreement!(gmac_aes192, "gmac", gmac, 192, 24, Def192, Ref192, SEED_192);
agreement!(gmac_aes256, "gmac", gmac, 256, 32, Def256, Ref256, SEED_256);
