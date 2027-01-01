//! The AES modes that have no comparison of their own between the engines, over the default
//! engine against the portable one, `Bitsliced`, through the key types users call
//! (`BlockCipherKey<AESInternal<_, Engine>, Mode>`, of which `AES128Key<Mode>` is the default
//! engine's): CBC encryption (padded, PKCS#7 and none, and whole blocks), CBC-CS1, -CS2 and
//! -CS3 in both directions, ECB (padded and whole blocks), CFB, CFB-8, OFB, CCM, XTS, CMAC, KW,
//! KWP and AES-GCM-SIV.
//!
//! # What of the hardware each reaches
//!
//! On the hardware engine every block call of a mode is the `asm` module's AES kernel at that
//! width (`aes::hazmat::engine`), and none of these modes has a kernel of its own as CTR, GCM
//! and GMAC do:
//! * one block at a time: CBC encryption, CBC-CS encryption, CFB and CFB-8 encryption, OFB,
//!   CMAC, KW and KWP, CCM's CBC-MAC;
//! * four, two and one: CBC-CS decryption, ECB both ways, CFB decryption, CFB-8 decryption, XTS
//!   both ways, GCM-SIV's counter blocks (its POLYVAL is the portable multiplier in every build);
//! * sixteen, eight, four, two and one: CCM's counter blocks, the only caller here of the 8- and
//!   16-block forward calls.
//!
//! So each mode's lengths run every count of blocks up to eight and a half, which crosses each
//! hand-over between the widths with and without a partial tail, then a spread to 64 KiB. CCM's
//! run as well the counts of [`CCM_MIXED_BLOCKS`], which mix the sixteens and eights with the
//! narrower calls, so that within one call each width hands over to each narrower one.
//!
//! # How
//!
//! For each key size, one key, IV, nonce or tweak and message per length from a seeded xorshift
//! generator. On the default engine every API that takes input of any length is fed in pieces and
//! must give the whole message's bytes, in both directions: the general feedings (whole, a byte
//! at a time, random pieces, odd sizes around the four- and eight-block groups, whole-block
//! pieces), every two-way split of the lengths either side of one, four and eight blocks and
//! every three-way split of those up to 65 bytes, and, at AES-256, `common/split_input.rs`'s
//! large families on a 128 KiB message (CFB-8 is fed its first 32 KiB). That is the stream modes
//! through their encryptors and decryptors (each call's output held to what its out-len method
//! promised), CCM's declared-length workers (the AAD fed too), and CMAC's generator and verifier.
//! The one-shot APIs (whole-block CBC and ECB, XTS's data units, KW and KWP, GCM-SIV) take the
//! message in one call; whole-block CBC and ECB are also fed in runs of blocks. Tampering is
//! refused: a CCM or GCM-SIV tag or ciphertext with one bit changed, a CMAC tag, a KW or KWP wrap.
//! A padded encryption of a length that is not whole blocks under no padding is refused at the
//! final call.
//!
//! The comparison with the portable engine is of the whole-message outputs, which the portable
//! engine computes without the feedings. Without `fips` the two engines' outputs must be the
//! same bytes; in every build the default engine's must hash to [`PINS`] (`common/engine_pins.rs`
//! has what a pin shows and how one is made). Correctness is anchored by each mode's known-answer
//! suites (SP 800-38A and bc-test-data for CBC, ECB, CFB and OFB, `aes_cbc_cs_*` for CBC-CS,
//! SP 800-38C, Wycheproof and bc-test-data for CCM, IEEE 1619 and Wycheproof for XTS, Wycheproof
//! and bc-test-data for CMAC, RFC 3394/5649 and Wycheproof for KW and KWP, RFC 8452 and
//! Wycheproof for GCM-SIV), which run on the default engine. What that engine is depends on the
//! build, as `aes_ctr_cbc_gmac_engine_agreement_tests` says; each test prints the engine type,
//! the engine the process ran and the time each side took.
//!
//! In a process whose engine is the portable one the feedings would compare that engine with
//! itself, so only the general feedings of the messages up to 136 bytes and the two-way splits
//! of the short lengths run there, and the test says so; `AES_AGREEMENT_FULL_FEEDS=1` runs them
//! all. That leaves no mode's buffering untested: each of these modes runs the same code over
//! either engine, the engine being only the block calls under it, so a process running the CPU's
//! instructions feeds the code the portable engine runs.

#![cfg(feature = "std")]

#[path = "common/split_input.rs"]
#[allow(dead_code, reason = "the tag hold-back splits are not used here")]
mod split_input;

#[path = "common/engine_pins.rs"]
#[allow(dead_code, reason = "`check_pin` is the split-input files'")]
mod engine_pins;

use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_core::hazmat::{
    BlockIVEncryptionKey, BlockPermutation, ECBDecryptionKey, ECBEncryptionKey,
    SymmetricIVEncryptionKey,
};
use bouncycastle_core::key_material::KeyMaterial;
use bouncycastle_core::symmetric_key::{
    AEADDeclaredDecryptionKey, AEADDeclaredEncryptionKey, AEADInPlaceDecryptionKey,
    AEADInPlaceEncryptionKey, BlockDecryptionKey, FromKeyMaterial, KeyUnwrappingKey,
    KeyWrappingKey, MACGenerationKey, MACVerificationKey, SymmetricDecryptionKey,
    SymmetricNonceEncryptionKey,
};
use bouncycastle_core::traits::{
    AEADCipherDecryptor, AEADCipherEncryptor, BlockCipherDecryptor, BlockCipherEncryptor,
    MACGenerator, MACVerifier, SymmetricCipherDecryptor, SymmetricCipherEncryptor,
};
use bouncycastle_symmetric::BlockCipherKey;
use bouncycastle_symmetric::aes::hazmat::AESInternal;
#[cfg(not(feature = "fips"))]
use bouncycastle_symmetric::aes::hazmat::engine::Bitsliced;
use bouncycastle_symmetric::aes::hazmat::engine::DefaultEngine;
use bouncycastle_symmetric::aes::{AES128Params, AES192Params, AES256Params};
use bouncycastle_symmetric::modes::hazmat::ecb::ECB;
use bouncycastle_symmetric::modes::{
    Blocks, CBC, CBC_CS_FINAL_LEN, CBC_CS1, CBC_CS2, CBC_CS3, CCM, CFB, CFB8, CMAC, GCM_SIV, KW,
    KWP, OFB, XTSKey,
};
use bouncycastle_symmetric::padding::{NoPadding, PKCS7};
use engine_pins::{LARGE, PRINT_PINS, SHORT, record};
use split_input::{Lcg, Split, first_difference, large, three_way, two_way};

/// The SHA-256 of each mode's transcript at each key size over the portable engine
/// (`common/engine_pins.rs`): for every message in order, its length as eight little-endian
/// bytes and then the whole-message output (ciphertext, with the tag after it for CCM and
/// GCM-SIV; the tag for CMAC; the wrap for KW and KWP).
const PINS: &[(&str, u32, &str)] = &[
    ("cbc-pkcs7", 128, "733aca1371888b72b9122ba4aef9412ec2c90d5f32a8ac3d16fd445fc217c732"),
    ("cbc-pkcs7", 192, "11aa7c75dff070e893a7e5794990c276871495a0fd7fd70586a908f23afde33c"),
    ("cbc-pkcs7", 256, "d9a5a7ede661302283a0b5b72cee7237496c120d9d2b20db95553aaa94de5c4a"),
    ("cbc-nopadding", 128, "012a1e765bde4165c431275c8190b2a2aa2cccebea939080cfdefd21a4076db1"),
    ("cbc-nopadding", 192, "e21e4af73be6cbfa618f5586afb216525fe53fe81fcf28c0024fc809d3b58e25"),
    ("cbc-nopadding", 256, "d47435d2d2b9d142af0afc7873914211b390728c4ccad5ce03fab39eec13f93b"),
    ("cbc-blocks", 128, "f4ec55d727ef087f7c419fb2b99eab329a0e3fdcc9af70b148d52686e68cc281"),
    ("cbc-blocks", 192, "6cc4744e5dc000c483b61059c32a1930347e93f4809d995ef9fb0eba1888b475"),
    ("cbc-blocks", 256, "08bde94bcfdba836401544161a7bccbfee2107453316223aa420c186ddc834eb"),
    ("cbc-cs1", 128, "43db0ef21b8c71b887b54ebb5f66988ffaabe36c20fa53de2bacf497a6cc14b9"),
    ("cbc-cs1", 192, "59df86b9e21880d7acbecaf849a720e8bef467cdedc984781935834830b45082"),
    ("cbc-cs1", 256, "4b8471c64ba45f2d794aa822eca3e948a5a6fb6c794c85ddb2be4eb6ef89af63"),
    ("cbc-cs2", 128, "c23aac6fad5e3b1334ff5aa909e788a104e9fccd531bd18019f75d3e7a17fb84"),
    ("cbc-cs2", 192, "42abf4674f4a755f10f54c0f3a4a6d3b50418ef039bf0f1c0ad0b1da3c8fa8d0"),
    ("cbc-cs2", 256, "596484fa2ad761974ec36764f973af4f66bab230ed320884c146bcff50845198"),
    ("cbc-cs3", 128, "6d6c25b51e1b64d1f8d1e386b68ce6a12460c3236817316f3cb250495413366f"),
    ("cbc-cs3", 192, "735f75d27e285ebfb0e85d4aedfc8bd33e8c25844224f9d2041d08cae0a51550"),
    ("cbc-cs3", 256, "26ead50839fa2b14060dd0b6e346d5ddca5768587dbe4d18248845d2f4e823f4"),
    ("ecb-pkcs7", 128, "5fa687ae5abf5fab3688a991743ed32a5c4abec5def59de3e055609e0ebf9c57"),
    ("ecb-pkcs7", 192, "ca4ee2fd945d746a2336cfcaa3dc7350b3a47258713f3b4a0f3a3980a83466ae"),
    ("ecb-pkcs7", 256, "9ece05c0e6dc3555e45878d47b3e79f7436ca4751fdff2eaf16b77e25d89df8d"),
    ("ecb-blocks", 128, "e1176b13b6981c38d9b059af28eac2bd56dfa891a784300e3d2bd9dd097134e7"),
    ("ecb-blocks", 192, "d8d52a39b102c06709b245cce269899b0da98217731f78dd3d9a2ef3ccd5835f"),
    ("ecb-blocks", 256, "eb10597cda321e6c02ac0e77fef504adf470f6bbac88986e671ff8043ffacafa"),
    ("cfb", 128, "cb9c0b684e02a7f536370e3187ab2b6170a10cb0a8ffd59050e44c86bd155d7f"),
    ("cfb", 192, "79e43d166abd755751348d44ea753fff611df7b88c11e497e59e55d27f58b5b6"),
    ("cfb", 256, "ebc8a749c317e204bce94e565c104ed7eba1b15161e5fee69cb1c74068054856"),
    ("cfb8", 128, "50aaa49304074644c8d6fe77eedeeafcbdc35b994de8fd532e51fd238b0fa1cf"),
    ("cfb8", 192, "db2ee3d7860129a48444b753af5eb467715e003f024b8bb3e548881ffcce83e2"),
    ("cfb8", 256, "8795d4cdaa856a9105fc698c427c8e2d3cf6fa26b70e7767892a3aed7a50f82d"),
    ("ofb", 128, "718cb3ec478f8190cf49c0f46be2d80a30a1aad6b1a5beca9e02dfae463e8e14"),
    ("ofb", 192, "06aca5d1933660921fc2e9a736f7d6641e8469ff8bf08205bc6f43ed2493dc0e"),
    ("ofb", 256, "173d8f92805796ff640e2ea57a9c4c2c4a0a0ba53dcac196ef4f038c0d43485b"),
    ("ccm", 128, "c3014817bfdba0f4cb65cbdb23318f0e81276471ad18dfe2f4b1f0c662e8b5ef"),
    ("ccm", 192, "81414248c4a8220ea41e67b7fa810653359b63b30e47b76b27907f1ecc5bd47b"),
    ("ccm", 256, "814cc1ab677160b4794df05faccaba5fd792ed70163de243938f557f32d0319d"),
    ("cmac", 128, "0abaa5c4a473a065f4b4e1df253eb791f06df05ed52ce6e952d5a4a306093492"),
    ("cmac", 192, "68cb69e7071d6e0a332825b9e927928f8047d45ab416dda1f1a39cf696923f27"),
    ("cmac", 256, "173f3afcb488d94fa81d491a7a6d4851311ddc1c3b62443338d1e43ef84e82b1"),
    ("kw", 128, "afb798c3616332ba30579fd043bb87b72836ccc2ec203d4d6de3d55494642858"),
    ("kw", 192, "d33535597b7b29d0fb50ea4fbb26e9514a6b3e25befaad64ec2993a8835135fe"),
    ("kw", 256, "2386d9e58434db11531c6984cc2f186e9d201f697302a6ba1922972cef1bd6ea"),
    ("kwp", 128, "c8a99aad76d107d361d19d86b879ffd3c32ba1fda205d76b3699de18f4e6228a"),
    ("kwp", 192, "dbfdecba0bc88f063de704f4e1e9aeb022baedd501ca06cd01c82d6cf7295a77"),
    ("kwp", 256, "b62f0a0ba5ca9bafb7e68f5ac3a827d2dd738cc3fc49f330e1f4b8fa0e18bcc1"),
    ("xts", 128, "ff1059ac4a9330502827877a88487f67f89c6f6816f3c79fe52cf74e549dc3c2"),
    ("xts", 256, "8d14300a0f8eb8c2ba1d0f28877010e3b78ff008cb413e647b2a53bf8780eb0f"),
    ("gcm-siv", 128, "d01bcf2f6294eb6de89308f5d493702fd36f9f380e46c68a519546fca6df0927"),
    ("gcm-siv", 256, "a4d7716752989a51e5502092e38386f6a0ef5040951fa4e5fb6253f6ed09d062"),
];

/// Where in [`lengths`] the [`SHORT`] lengths start: after 0..=136 and the seven of the spread.
const SHORT_AT: usize = 137 + 7;

/// Where in [`lengths`] the [`LARGE`] message is, the one the large families are run on.
const LARGE_AT: usize = SHORT_AT + SHORT.len();

/// How much of the [`LARGE`] message CFB-8 is fed, its general feedings and its large families:
/// CFB-8 makes a block call per byte, and a stream mode's ciphertext of a prefix is the same
/// prefix of the whole message's. Every family keeps every member at this length (the
/// longest boundary piece is 16385 bytes after 17).
const CFB8_LARGE_ON: usize = 32_768;

/// The key size at which the large families run, for every mode; at the other two every other
/// feeding runs. How a mode buffers its pieces is the same at every key size, and the large
/// families are most of this file's time.
const LARGE_FAMILIES_BITS: u32 = 256;

/// What the default engine's side feeds: nothing (the portable engine's side, and while the
/// pins are made), every feeding but the large families, or every feeding.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Feed {
    Off,
    WithoutLarge,
    All,
}

impl Feed {
    fn any(self) -> bool {
        self != Feed::Off
    }
}

/// Message lengths: every one in 0..=136 (every count of blocks to eight and a half, with every
/// partial tail), a spread to 64 KiB, then [`SHORT`] again and [`LARGE`].
fn lengths() -> Vec<usize> {
    (0..=136).chain([255, 256, 257, 1024, 1031, 4111, 65543]).chain(SHORT).chain([LARGE]).collect()
}

/// The counts of whole blocks CCM's further lengths are made of: every count from nine to
/// fifteen, then 17, 18, 20 and a sample to 63, so that one message's counter blocks take
/// sixteens or eights and then narrower calls. Nine is eight then one, 17 sixteen then one and
/// 20 sixteen then four, the hand-overs the others do not make.
const CCM_MIXED_BLOCKS: [usize; 14] = [9, 10, 11, 12, 13, 14, 15, 17, 18, 20, 24, 31, 47, 63];

/// CCM's message lengths: [`lengths`], then each count of [`CCM_MIXED_BLOCKS`] whole and with a
/// tail of 1 and of 15 bytes. These come after the others, which keep their place, and are fed
/// the general feedings as the spread is.
fn ccm_lengths() -> Vec<usize> {
    let mixed = CCM_MIXED_BLOCKS.iter().flat_map(|b| [16 * b, 16 * b + 1, 16 * b + 15]);
    lengths().into_iter().chain(mixed).collect()
}

/// The feedings for the `index`th message of [`lengths`], of `len` bytes (more than the
/// plaintext for a padded ciphertext): the general feedings for every message, and for the
/// messages of [`SHORT`] and [`LARGE`] the exhaustive and the large families.
fn splits(seed: u64, index: usize, len: usize, feed: Feed) -> Vec<Split> {
    engine_pins::splits(seed, index, len, |out, full| {
        let short = (SHORT_AT..LARGE_AT).contains(&index);
        if !full {
            if short {
                out.extend(two_way(len));
            }
        } else if index == LARGE_AT {
            if feed != Feed::All {
                return;
            }
            // Every large family, the two boundary ones with a first (or last) piece of 1, 15,
            // 16 and 17 bytes only: the one-block-at-a-time modes make a block call per block,
            // and CFB-8 one per byte, so all of 1..=17 would make this file several times
            // slower.
            out.extend(large(len, seed ^ len as u64, 32).into_iter().filter(|split| {
                let edge = if split.family == "tail-boundary" {
                    split.pieces[split.pieces.len() - 1]
                } else {
                    split.pieces[0]
                };
                !split.family.ends_with("boundary") || [1, 15, 16, 17].contains(&edge)
            }));
        } else if short {
            out.extend(two_way(len));
            if len <= 65 {
                out.extend(three_way(len));
            }
        }
    })
}

/// Runs of blocks for the whole-block APIs: one at a time, random runs of 1..=10, odd runs.
fn block_runs(seed: u64, blocks: usize) -> Vec<Vec<usize>> {
    let rng = &mut Lcg(seed ^ ((blocks as u64 + 1) << 32));
    let mut out = vec![vec![blocks], vec![1; blocks]];
    let (mut random, mut rest) = (Vec::new(), blocks);
    while rest > 0 {
        let take = rng.between(1, 10).min(rest);
        random.push(take);
        rest -= take;
    }
    out.push(random);
    let (mut odd, mut rest, mut i) = (Vec::new(), blocks, 0);
    while rest > 0 {
        let take = [1, 3, 5, 7, 9, 15, 17][i % 7].min(rest);
        odd.push(take);
        rest -= take;
        i += 1;
    }
    out.push(odd);
    out
}

fn same(ctx: &str, family: &str, pieces: &[usize], got: &[u8], want: &[u8]) {
    if let Some(at) = first_difference(got, want) {
        let shown: Vec<usize> = pieces.iter().copied().take(12).collect();
        panic!(
            "{ctx} {family} {shown:?}{}: differs at offset {at} (lengths {} and {})",
            if pieces.len() > 12 { "..." } else { "" },
            got.len(),
            want.len()
        );
    }
}

/// A key of type `K` drawn from `rng`, of the key type `K` takes.
fn key<K: FromKeyMaterial<L>, const L: usize>(rng: &mut Lcg) -> K {
    let material = KeyMaterial::<L>::from_bytes_as_type(&rng.bytes(L), K::KEY_TYPE).unwrap();
    K::from_key_material(&material).unwrap()
}

/// `data` through an encryptor fed by `pieces`, each call's output held to what
/// `do_encrypt_out_len` promised, then its final call.
fn encrypt_fed<E, const IL: usize, const FL: usize>(
    mut enc: E,
    data: &[u8],
    pieces: &[usize],
) -> Result<Vec<u8>, SymmetricCipherError>
where
    E: SymmetricCipherEncryptor<IL, FL>,
{
    let (mut out, mut at) = (Vec::new(), 0);
    for &n in pieces {
        let promised = enc.do_encrypt_out_len(n);
        let mut buf = vec![0u8; promised];
        let written = enc.do_encrypt_out(&data[at..at + n], &mut buf)?;
        assert_eq!(written, promised, "{pieces:?}: encrypt count");
        out.extend_from_slice(&buf[..written]);
        at += n;
    }
    out.extend_from_slice(enc.do_encrypt_final()?.as_slice());
    Ok(out)
}

/// The decryption counterpart of [`encrypt_fed`].
fn decrypt_fed<D, const IL: usize, const FL: usize>(
    mut dec: D,
    data: &[u8],
    pieces: &[usize],
) -> Result<Vec<u8>, SymmetricCipherError>
where
    D: SymmetricCipherDecryptor<IL, FL>,
{
    let (mut out, mut at) = (Vec::new(), 0);
    for &n in pieces {
        let promised = dec.do_decrypt_out_len(n);
        let mut buf = vec![0u8; promised];
        let written = dec.do_decrypt_out(&data[at..at + n], &mut buf)?;
        assert_eq!(written, promised, "{pieces:?}: decrypt count");
        out.extend_from_slice(&buf[..written]);
        at += n;
    }
    out.extend_from_slice(dec.do_decrypt_final()?.as_slice());
    Ok(out)
}

/// One message of a stream mode: the whole message encrypted and decrypted back, and with
/// `feed` every feeding of [`splits`] in both directions held to them, those of the [`LARGE`]
/// message on its first `large_on` bytes. Returns the ciphertext.
#[allow(clippy::too_many_arguments, reason = "the message, its place and its two workers")]
fn stream_message<E, D, const IL: usize, const FL: usize>(
    ctx: &str,
    seed: u64,
    index: usize,
    pt: &[u8],
    enc: &dyn Fn() -> E,
    dec: &dyn Fn() -> D,
    feed: Feed,
    large_on: usize,
) -> Vec<u8>
where
    E: SymmetricCipherEncryptor<IL, FL>,
    D: SymmetricCipherDecryptor<IL, FL>,
{
    let ct = encrypt_fed(enc(), pt, &[pt.len()]).unwrap_or_else(|e| panic!("{ctx}: {e:?}"));
    let back = decrypt_fed(dec(), &ct, &[ct.len()]).unwrap_or_else(|e| panic!("{ctx}: {e:?}"));
    same(ctx, "round trip", &[], &back, pt);
    if feed.any() {
        let (pt, ct) = if index == LARGE_AT && large_on < pt.len() {
            assert_eq!(ct.len(), pt.len(), "{ctx}: only a stream mode is fed a prefix");
            (&pt[..large_on], &ct[..large_on])
        } else {
            (pt, &ct[..])
        };
        for split in splits(seed, index, pt.len(), feed) {
            let got = encrypt_fed(enc(), pt, &split.pieces)
                .unwrap_or_else(|e| panic!("{ctx} encrypt {}: {e:?}", split.family));
            same(&format!("{ctx} encrypt"), split.family, &split.pieces, &got, ct);
        }
        for split in splits(seed, index, ct.len(), feed) {
            let got = decrypt_fed(dec(), ct, &split.pieces)
                .unwrap_or_else(|e| panic!("{ctx} decrypt {}: {e:?}", split.family));
            same(&format!("{ctx} decrypt"), split.family, &split.pieces, &got, pt);
        }
    }
    ct
}

/// A stream mode started from an IV the caller supplies (CBC padded, CBC-CS, CFB, CFB-8) over
/// key type `K`, for every length `valid` accepts; with `feed`, a length it refuses is refused
/// by the encryptor's final call. Returns the transcript of the ciphertexts.
fn iv_stream<K, const L: usize, const FL: usize>(
    seed: u64,
    feed: Feed,
    valid: fn(usize) -> bool,
    large_on: usize,
) -> Vec<u8>
where
    K: FromKeyMaterial<L> + SymmetricIVEncryptionKey<L, 16, FL> + SymmetricDecryptionKey<L, 16, FL>,
{
    let (rng, mut transcript) = (&mut Lcg(seed), Vec::new());
    let name = core::any::type_name::<K>();
    for (index, len) in lengths().into_iter().enumerate() {
        let key = key::<K, L>(rng);
        let iv: [u8; 16] = rng.bytes(16).try_into().unwrap();
        let pt = rng.bytes(len);
        let ctx = format!("{name} seed={seed:#018x} len={len}");
        if !valid(len) {
            if feed.any() {
                let refused = encrypt_fed(key.create_encryptor_iv(&iv), &pt, &[len]);
                assert!(refused.is_err(), "{ctx}: a length the mode refuses was accepted");
            }
            continue;
        }
        let enc = || key.create_encryptor_iv(&iv);
        let dec = || key.create_decryptor(&iv);
        let ct = stream_message(&ctx, seed, index, &pt, &enc, &dec, feed, large_on);
        record(&mut transcript, &ct);
    }
    transcript
}

/// A stream mode started from a nonce (OFB) or from nothing (ECB padded) over key type `K`, for
/// every length `valid` accepts, as [`iv_stream`].
fn nonce_stream<K, const L: usize, const IL: usize, const FL: usize>(
    seed: u64,
    feed: Feed,
    valid: fn(usize) -> bool,
) -> Vec<u8>
where
    K: FromKeyMaterial<L>
        + SymmetricNonceEncryptionKey<L, IL, FL>
        + SymmetricDecryptionKey<L, IL, FL>,
{
    let (rng, mut transcript) = (&mut Lcg(seed), Vec::new());
    let name = core::any::type_name::<K>();
    for (index, len) in lengths().into_iter().enumerate() {
        let key = key::<K, L>(rng);
        let nonce: [u8; IL] = rng.bytes(IL).try_into().unwrap();
        let pt = rng.bytes(len);
        let ctx = format!("{name} seed={seed:#018x} len={len}");
        if !valid(len) {
            if feed.any() {
                let refused = encrypt_fed(key.create_encryptor_nonce(&nonce), &pt, &[len]);
                assert!(refused.is_err(), "{ctx}: a length the mode refuses was accepted");
            }
            continue;
        }
        let enc = || key.create_encryptor_nonce(&nonce);
        let dec = || key.create_decryptor(&nonce);
        let ct = stream_message(&ctx, seed, index, &pt, &enc, &dec, feed, LARGE);
        record(&mut transcript, &ct);
    }
    transcript
}

/// Whole-block CBC over key type `K`: each run of blocks encrypted and decrypted, and with
/// `feed` fed in runs of blocks both ways. Returns the transcript of the ciphertexts.
fn cbc_blocks<K, const L: usize>(seed: u64, feed: Feed) -> Vec<u8>
where
    K: FromKeyMaterial<L> + BlockIVEncryptionKey<L, 16, 16> + BlockDecryptionKey<L, 16, 16>,
{
    let (rng, mut transcript) = (&mut Lcg(seed), Vec::new());
    let name = core::any::type_name::<K>();
    for len in lengths().into_iter().filter(|len| len % 16 == 0) {
        let blocks = len / 16;
        let key = key::<K, L>(rng);
        let iv: [u8; 16] = rng.bytes(16).try_into().unwrap();
        let pt = rng.bytes(len);
        let ctx = format!("{name} seed={seed:#018x} blocks={blocks}");
        let run = |runs: &[usize], encrypting: bool, input: &[u8]| {
            let mut buf = input.to_vec();
            let (chunks, _) = buf.as_chunks_mut::<16>();
            let mut at = 0;
            if encrypting {
                let mut enc = key.create_encryptor_iv(&iv);
                for &n in runs {
                    enc.do_encrypt_blocks_inplace(&mut chunks[at..at + n]).unwrap();
                    at += n;
                }
            } else {
                let mut dec = key.create_decryptor(&iv);
                for &n in runs {
                    dec.do_decrypt_blocks_inplace(&mut chunks[at..at + n]).unwrap();
                    at += n;
                }
            }
            buf
        };
        let ct = run(&[blocks], true, &pt);
        same(&ctx, "round trip", &[], &run(&[blocks], false, &ct), &pt);
        if feed.any() {
            for runs in block_runs(seed, blocks) {
                same(&format!("{ctx} encrypt"), "runs", &runs, &run(&runs, true, &pt), &ct);
                same(&format!("{ctx} decrypt"), "runs", &runs, &run(&runs, false, &ct), &pt);
            }
        }
        record(&mut transcript, &ct);
    }
    transcript
}

/// Whole-block ECB over key type `K`, as [`cbc_blocks`]: ECB is the same for each block, so a
/// run of blocks is a one-shot call on its own.
fn ecb_blocks<K, const L: usize>(seed: u64, feed: Feed) -> Vec<u8>
where
    K: FromKeyMaterial<L> + ECBEncryptionKey<L, 16> + ECBDecryptionKey<L, 16>,
{
    let (rng, mut transcript) = (&mut Lcg(seed), Vec::new());
    let name = core::any::type_name::<K>();
    for len in lengths().into_iter().filter(|len| len % 16 == 0) {
        let blocks = len / 16;
        let key = key::<K, L>(rng);
        let pt = rng.bytes(len);
        let ctx = format!("{name} seed={seed:#018x} blocks={blocks}");
        let run = |runs: &[usize], encrypting: bool, input: &[u8]| {
            let mut buf = input.to_vec();
            let mut at = 0;
            for &n in runs {
                let part = &mut buf[at * 16..(at + n) * 16];
                if encrypting {
                    key.encrypt_inplace(part).unwrap();
                } else {
                    key.decrypt_inplace(part).unwrap();
                }
                at += n;
            }
            buf
        };
        let ct = run(&[blocks], true, &pt);
        same(&ctx, "round trip", &[], &run(&[blocks], false, &ct), &pt);
        if feed.any() {
            for runs in block_runs(seed, blocks) {
                same(&format!("{ctx} encrypt"), "runs", &runs, &run(&runs, true, &pt), &ct);
                same(&format!("{ctx} decrypt"), "runs", &runs, &run(&runs, false, &ct), &pt);
            }
        }
        record(&mut transcript, &ct);
    }
    transcript
}

/// CCM through its declared-length workers over key type `K`, at [`ccm_lengths`]: the AAD (its
/// length walking 0..=40) and the message encrypted and decrypted whole, and with `feed` the message fed by
/// every feeding and the AAD one byte then the rest, both ways; a tag or a ciphertext with one bit
/// changed refused, also through the in-place one-shot. Returns the transcript of ciphertext and
/// tag.
fn ccm<K, const L: usize>(seed: u64, feed: Feed) -> Vec<u8>
where
    K: FromKeyMaterial<L>
        + AEADDeclaredEncryptionKey<L, 12, 16, 16>
        + AEADDeclaredDecryptionKey<L, 12, 16, 16>
        + AEADInPlaceEncryptionKey<L, 12, 16>
        + AEADInPlaceDecryptionKey<L, 12, 16>,
{
    let (rng, mut transcript) = (&mut Lcg(seed), Vec::new());
    let name = core::any::type_name::<K>();
    for (index, len) in ccm_lengths().into_iter().enumerate() {
        let key = key::<K, L>(rng);
        let nonce: [u8; 12] = rng.bytes(12).try_into().unwrap();
        let aad = rng.bytes(index % 41);
        let pt = rng.bytes(len);
        let ctx = format!("{name} seed={seed:#018x} len={len} aad={}", aad.len());
        let aad_pieces: &[usize] = if aad.is_empty() { &[0] } else { &[1, aad.len() - 1] };
        let encrypt = |aad_pieces: &[usize], pieces: &[usize]| {
            let mut enc = key.create_encryptor_nonce(&nonce, aad.len(), len).unwrap();
            let mut at = 0;
            for &n in aad_pieces {
                enc.do_update_aad(&aad[at..at + n]).unwrap();
                at += n;
            }
            let (mut ct, mut at) = (Vec::new(), 0);
            for &n in pieces {
                let mut buf = vec![0u8; enc.do_encrypt_out_len(n)];
                let written = enc.do_encrypt_out(&pt[at..at + n], &mut buf).unwrap();
                ct.extend_from_slice(&buf[..written]);
                at += n;
            }
            let (last, tag) = enc.do_encrypt_final_detached().unwrap();
            ct.extend_from_slice(last.as_slice());
            (ct, tag)
        };
        let decrypt = |aad_pieces: &[usize], ct: &[u8], tag: &[u8; 16], pieces: &[usize]| {
            let mut dec = key.create_decryptor(&nonce, aad.len(), len).unwrap();
            let mut at = 0;
            for &n in aad_pieces {
                dec.do_update_aad(&aad[at..at + n]).unwrap();
                at += n;
            }
            let (mut out, mut at) = (Vec::new(), 0);
            for &n in pieces {
                let mut buf = vec![0u8; dec.do_decrypt_out_len(n)];
                let written = dec.do_decrypt_out(&ct[at..at + n], &mut buf)?;
                out.extend_from_slice(&buf[..written]);
                at += n;
            }
            out.extend_from_slice(dec.do_decrypt_final_detached(tag)?.as_slice());
            Ok::<_, SymmetricCipherError>(out)
        };
        let (ct, tag) = encrypt(&[aad.len()], &[len]);
        same(&ctx, "round trip", &[], &decrypt(&[aad.len()], &ct, &tag, &[len]).unwrap(), &pt);
        let mut inplace = pt.clone();
        let (_, inplace_tag) =
            key.encrypt_detached_inplace_nonce(&nonce, &aad, &mut inplace).unwrap();
        same(&ctx, "in place", &[], &inplace, &ct);
        assert_eq!(inplace_tag, tag, "{ctx}: in-place tag");
        if feed.any() {
            for split in splits(seed, index, len, feed) {
                let (got, got_tag) = encrypt(aad_pieces, &split.pieces);
                same(&format!("{ctx} encrypt"), split.family, &split.pieces, &got, &ct);
                assert_eq!(got_tag, tag, "{ctx} {}: tag", split.family);
                let back = decrypt(aad_pieces, &ct, &tag, &split.pieces).unwrap();
                same(&format!("{ctx} decrypt"), split.family, &split.pieces, &back, &pt);
            }
            let mut bad_tag = tag;
            bad_tag[index % 16] ^= 1 << (index % 8);
            assert!(decrypt(&[aad.len()], &ct, &bad_tag, &[len]).is_err(), "{ctx}: bad tag");
            let mut buf = ct.clone();
            assert!(
                key.decrypt_detached_inplace(&nonce, &aad, &mut buf, &bad_tag).is_err(),
                "{ctx}: bad tag, in place"
            );
            if !ct.is_empty() {
                let mut bad_ct = ct.clone();
                bad_ct[index % ct.len()] ^= 1;
                assert!(decrypt(&[aad.len()], &bad_ct, &tag, &[len]).is_err(), "{ctx}: bad ct");
            }
        }
        record(&mut transcript, &ct);
        record(&mut transcript, &tag);
    }
    transcript
}

/// AES-GCM-SIV through its in-place one-shots over key type `K`: the AAD (its length walking
/// 0..=40) and each message encrypted and decrypted back; with `feed` a tag or ciphertext with
/// one bit changed refused. Returns the transcript of ciphertext and tag.
fn gcm_siv<K, const L: usize>(seed: u64, feed: Feed) -> Vec<u8>
where
    K: FromKeyMaterial<L>
        + AEADInPlaceEncryptionKey<L, 12, 16>
        + AEADInPlaceDecryptionKey<L, 12, 16>,
{
    let (rng, mut transcript) = (&mut Lcg(seed), Vec::new());
    let name = core::any::type_name::<K>();
    for (index, len) in lengths().into_iter().enumerate() {
        let key = key::<K, L>(rng);
        let nonce: [u8; 12] = rng.bytes(12).try_into().unwrap();
        let aad = rng.bytes(index % 41);
        let pt = rng.bytes(len);
        let ctx = format!("{name} seed={seed:#018x} len={len} aad={}", aad.len());
        let mut ct = pt.clone();
        let (_, tag) = key.encrypt_detached_inplace_nonce(&nonce, &aad, &mut ct).unwrap();
        let mut back = ct.clone();
        key.decrypt_detached_inplace(&nonce, &aad, &mut back, &tag).unwrap();
        same(&ctx, "round trip", &[], &back, &pt);
        if feed.any() {
            let mut bad_tag = tag;
            bad_tag[index % 16] ^= 1 << (index % 8);
            let mut buf = ct.clone();
            assert!(
                key.decrypt_detached_inplace(&nonce, &aad, &mut buf, &bad_tag).is_err(),
                "{ctx}: a changed tag must be refused"
            );
            if !ct.is_empty() {
                let mut buf = ct.clone();
                buf[index % ct.len()] ^= 1;
                assert!(
                    key.decrypt_detached_inplace(&nonce, &aad, &mut buf, &tag).is_err(),
                    "{ctx}: a changed ciphertext must be refused"
                );
            }
        }
        record(&mut transcript, &ct);
        record(&mut transcript, &tag);
    }
    transcript
}

/// XTS over `P` with a key of `L` bytes: every data-unit length XTS takes in the sweep (16 bytes
/// and over, whole blocks and with ciphertext stealing), encrypted and decrypted back under a
/// random tweak. A one-shot: there is nothing to feed. Returns the transcript of the ciphertexts.
fn xts<P, const L: usize>(seed: u64, _feed: Feed) -> Vec<u8>
where
    P: BlockPermutation<16>,
    XTSKey<P>: FromKeyMaterial<L>,
{
    let (rng, mut transcript) = (&mut Lcg(seed), Vec::new());
    let name = core::any::type_name::<P>();
    for len in lengths().into_iter().filter(|len| *len >= 16) {
        let key = key::<XTSKey<P>, L>(rng);
        let tweak: [u8; 16] = rng.bytes(16).try_into().unwrap();
        let pt = rng.bytes(len);
        let ctx = format!("{name} XTS seed={seed:#018x} len={len}");
        let mut ct = pt.clone();
        key.encrypt_inplace(&tweak, &mut ct).unwrap_or_else(|e| panic!("{ctx}: {e:?}"));
        let mut back = ct.clone();
        key.decrypt_inplace(&tweak, &mut back).unwrap_or_else(|e| panic!("{ctx}: {e:?}"));
        same(&ctx, "round trip", &[], &back, &pt);
        record(&mut transcript, &ct);
    }
    transcript
}

/// CMAC over key type `K`: each message's tag, and with `feed` every feeding through the
/// generator and the verifier, and a tag with one bit changed refused. Returns the transcript of
/// the tags.
fn cmac<K, const L: usize>(seed: u64, feed: Feed) -> Vec<u8>
where
    K: FromKeyMaterial<L> + MACGenerationKey<16> + MACVerificationKey<16>,
{
    let (rng, mut transcript) = (&mut Lcg(seed), Vec::new());
    let name = core::any::type_name::<K>();
    for (index, len) in lengths().into_iter().enumerate() {
        let key = key::<K, L>(rng);
        let data = rng.bytes(len);
        let ctx = format!("{name} seed={seed:#018x} len={len}");
        let mut g = key.create_generator();
        g.do_update(&data);
        let tag = g.do_final();
        if feed.any() {
            for split in splits(seed, index, len, feed) {
                let (mut g, mut v, mut at) = (key.create_generator(), key.create_verifier(), 0);
                for &n in &split.pieces {
                    g.do_update(&data[at..at + n]);
                    v.do_update(&data[at..at + n]);
                    at += n;
                }
                same(&format!("{ctx} tag"), split.family, &split.pieces, &g.do_final(), &tag);
                assert!(v.do_verify_final(&tag).is_ok(), "{ctx} {}: must verify", split.family);
            }
            let mut bad = tag;
            bad[index % 16] ^= 1 << (index % 8);
            let mut v = key.create_verifier();
            v.do_update(&data);
            assert!(v.do_verify_final(&bad).is_err(), "{ctx}: a changed tag must be refused");
        }
        record(&mut transcript, &tag);
    }
    transcript
}

/// KW or KWP over key type `K`: every length `valid` accepts wrapped and unwrapped back, and
/// with `feed` a wrap with one bit changed refused. Returns the transcript of the wraps.
fn wrap<K, const L: usize>(seed: u64, feed: Feed, valid: fn(usize) -> bool) -> Vec<u8>
where
    K: FromKeyMaterial<L> + KeyWrappingKey<L> + KeyUnwrappingKey<L>,
{
    let (rng, mut transcript) = (&mut Lcg(seed), Vec::new());
    let name = core::any::type_name::<K>();
    for (index, len) in lengths().into_iter().enumerate().filter(|(_, len)| valid(*len)) {
        let key = key::<K, L>(rng);
        let pt = rng.bytes(len);
        let ctx = format!("{name} seed={seed:#018x} len={len}");
        let wrapped = key.wrap(&pt).unwrap_or_else(|e| panic!("{ctx}: {e:?}"));
        let back = key.unwrap(&wrapped).unwrap_or_else(|e| panic!("{ctx}: {e:?}"));
        same(&ctx, "round trip", &[], &back, &pt);
        if feed.any() {
            let mut bad = wrapped.clone();
            let at = index % bad.len();
            bad[at] ^= 1 << (index % 8);
            assert!(key.unwrap(&bad).is_err(), "{ctx}: a changed wrap must be refused");
        }
        record(&mut transcript, &wrapped);
    }
    transcript
}

/// The modes whose messages are not fed in pieces: their APIs take a message in one call, so
/// a process whose engine is the portable one reduces nothing for them.
const UNSPLIT: [&str; 4] = ["xts", "gcm-siv", "kw", "kwp"];

/// A seed per mode and key size: FNV-1a of the mode's name, mixed with the key size.
const fn seed(mode: &str, bits: u32) -> u64 {
    let bytes = mode.as_bytes();
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    let mut i = 0;
    while i < bytes.len() {
        hash = (hash ^ bytes[i] as u64).wrapping_mul(0x0100_0000_01b3);
        i += 1;
    }
    (hash ^ (bits as u64) << 40) | 1
}

/// What the default engine's side feeds at key size `bits`: nothing while the pins are being
/// made, as the feedings do not change a transcript and over the portable engine take minutes;
/// the large families at [`LARGE_FAMILIES_BITS`] only.
fn feeding(bits: u32) -> Feed {
    if std::env::var(PRINT_PINS).is_ok() {
        Feed::Off
    } else if bits == LARGE_FAMILIES_BITS {
        Feed::All
    } else {
        Feed::WithoutLarge
    }
}

fn any(_: usize) -> bool {
    true
}

fn whole_blocks(len: usize) -> bool {
    len.is_multiple_of(16)
}

fn at_least_a_block(len: usize) -> bool {
    len >= 16
}

fn kw_lengths(len: usize) -> bool {
    len >= 16 && len.is_multiple_of(8)
}

fn kwp_lengths(len: usize) -> bool {
    len >= 1
}

type D128 = AESInternal<AES128Params, DefaultEngine<AES128Params>>;
type D192 = AESInternal<AES192Params, DefaultEngine<AES192Params>>;
type D256 = AESInternal<AES256Params, DefaultEngine<AES256Params>>;
#[cfg(not(feature = "fips"))]
type R128 = AESInternal<AES128Params, Bitsliced<AES128Params>>;
#[cfg(not(feature = "fips"))]
type R192 = AESInternal<AES192Params, Bitsliced<AES192Params>>;
#[cfg(not(feature = "fips"))]
type R256 = AESInternal<AES256Params, Bitsliced<AES256Params>>;

/// One test per mode and key size: `$body` with `$k` the mode `$m`'s key over the default
/// engine's permutation `$d` and `$feed` from [`feeding`], and where the build allows a key on it
/// with `$k` over the portable engine's `$r` and `$feed` off, against each other and the pin;
/// `$seed` is the test's seed and `$l` the key length.
macro_rules! agreement {
    ($test:ident, $mode:literal, $bits:literal, $len:literal, $d:ident, $r:ident, $m:ty,
     |$k:ident, $l:ident, $seed:ident, $feed:ident| $body:expr) => {
        #[test]
        // rustfmt puts braces around a long body at the call site.
        #[allow(unused_braces)]
        fn $test() {
            const SEED: u64 = seed($mode, $bits);
            const $l: usize = $len;
            #[cfg(not(feature = "fips"))]
            let portable: Option<Box<dyn FnOnce() -> Vec<u8>>> = Some(Box::new(|| {
                type $k = BlockCipherKey<$r, $m>;
                let ($seed, $feed) = (SEED, Feed::Off);
                $body
            }));
            #[cfg(feature = "fips")]
            let portable: Option<Box<dyn FnOnce() -> Vec<u8>>> = None;
            let default = || {
                type $k = BlockCipherKey<$d, $m>;
                let ($seed, $feed) = (SEED, feeding($bits));
                $body
            };
            engine_pins::compare(PINS, &UNSPLIT, $mode, $bits, default, portable);
        }
    };
}

/// [`agreement`] at the three key sizes.
macro_rules! three_sizes {
    ($mode:literal, [$t128:ident, $t192:ident, $t256:ident], $m:ty,
     |$k:ident, $l:ident, $seed:ident, $feed:ident| $body:expr) => {
        agreement!($t128, $mode, 128, 16, D128, R128, $m, |$k, $l, $seed, $feed| $body);
        agreement!($t192, $mode, 192, 24, D192, R192, $m, |$k, $l, $seed, $feed| $body);
        agreement!($t256, $mode, 256, 32, D256, R256, $m, |$k, $l, $seed, $feed| $body);
    };
}

/// As [`agreement`] for a mode whose key cannot be made over the portable engine: XTS and
/// AES-GCM-SIV take a permutation that carries their marker trait (`XTSPermutation`,
/// `GCMSIVPermutation`), which this crate gives only the default engine's AES types, so the
/// portable engine's side is the pin alone, in every build. The pins come from builds whose
/// default engine is the portable one. `$p` is the default engine's permutation.
macro_rules! pinned {
    ($test:ident, $mode:literal, $bits:literal, $d:ident, |$p:ident, $seed:ident, $feed:ident| $body:expr) => {
        #[test]
        fn $test() {
            const SEED: u64 = seed($mode, $bits);
            let default = || {
                type $p = $d;
                let ($seed, $feed) = (SEED, feeding($bits));
                $body
            };
            engine_pins::compare(PINS, &UNSPLIT, $mode, $bits, default, None);
        }
    };
}

type Pkcs7Cbc = CBC<PKCS7>;
type NoPadCbc = CBC<NoPadding>;
type BlocksCbc = CBC<Blocks>;
type Pkcs7Ecb = ECB<PKCS7>;
type BlocksEcb = ECB<Blocks>;
const CS_FINAL: usize = CBC_CS_FINAL_LEN;

three_sizes!("cbc-pkcs7", [cbc_pkcs7_128, cbc_pkcs7_192, cbc_pkcs7_256], Pkcs7Cbc, |K, L, s, f| {
    iv_stream::<K, L, 16>(s, f, any, LARGE)
});
three_sizes!(
    "cbc-nopadding",
    [cbc_nopad_128, cbc_nopad_192, cbc_nopad_256],
    NoPadCbc,
    |K, L, s, f| { iv_stream::<K, L, 16>(s, f, whole_blocks, LARGE) }
);
three_sizes!(
    "cbc-blocks",
    [cbc_blocks_128, cbc_blocks_192, cbc_blocks_256],
    BlocksCbc,
    |K, L, s, f| { cbc_blocks::<K, L>(s, f) }
);
three_sizes!("cbc-cs1", [cbc_cs1_128, cbc_cs1_192, cbc_cs1_256], CBC_CS1, |K, L, s, f| {
    iv_stream::<K, L, CS_FINAL>(s, f, at_least_a_block, LARGE)
});
three_sizes!("cbc-cs2", [cbc_cs2_128, cbc_cs2_192, cbc_cs2_256], CBC_CS2, |K, L, s, f| {
    iv_stream::<K, L, CS_FINAL>(s, f, at_least_a_block, LARGE)
});
three_sizes!("cbc-cs3", [cbc_cs3_128, cbc_cs3_192, cbc_cs3_256], CBC_CS3, |K, L, s, f| {
    iv_stream::<K, L, CS_FINAL>(s, f, at_least_a_block, LARGE)
});
three_sizes!("ecb-pkcs7", [ecb_pkcs7_128, ecb_pkcs7_192, ecb_pkcs7_256], Pkcs7Ecb, |K, L, s, f| {
    nonce_stream::<K, L, 0, 16>(s, f, any)
});
three_sizes!(
    "ecb-blocks",
    [ecb_blocks_128, ecb_blocks_192, ecb_blocks_256],
    BlocksEcb,
    |K, L, s, f| { ecb_blocks::<K, L>(s, f) }
);
three_sizes!("cfb", [cfb_128, cfb_192, cfb_256], CFB, |K, L, s, f| iv_stream::<K, L, 0>(
    s, f, any, LARGE
));
three_sizes!("cfb8", [cfb8_128, cfb8_192, cfb8_256], CFB8, |K, L, s, f| iv_stream::<K, L, 0>(
    s, f, any, CFB8_LARGE_ON
));
three_sizes!("ofb", [ofb_128, ofb_192, ofb_256], OFB, |K, L, s, f| nonce_stream::<K, L, 16, 0>(
    s, f, any
));
three_sizes!("ccm", [ccm_128, ccm_192, ccm_256], CCM, |K, L, s, f| ccm::<K, L>(s, f));
three_sizes!("cmac", [cmac_128, cmac_192, cmac_256], CMAC, |K, L, s, f| cmac::<K, L>(s, f));
three_sizes!("kw", [kw_128, kw_192, kw_256], KW, |K, L, s, f| wrap::<K, L>(s, f, kw_lengths));
three_sizes!("kwp", [kwp_128, kwp_192, kwp_256], KWP, |K, L, s, f| wrap::<K, L>(s, f, kwp_lengths));
pinned!(xts_128, "xts", 128, D128, |P, s, f| xts::<P, 32>(s, f));
pinned!(xts_256, "xts", 256, D256, |P, s, f| xts::<P, 64>(s, f));
pinned!(gcm_siv_128, "gcm-siv", 128, D128, |P, s, f| gcm_siv::<BlockCipherKey<P, GCM_SIV>, 16>(
    s, f
));
pinned!(gcm_siv_256, "gcm-siv", 256, D256, |P, s, f| gcm_siv::<BlockCipherKey<P, GCM_SIV>, 32>(
    s, f
));
