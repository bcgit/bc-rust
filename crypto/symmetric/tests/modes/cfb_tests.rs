//! Structural tests for CFB, driven by a toy permutation.
//!
//! These check the properties of the *mode* -- the keystream construction, chaining, call
//! sequencing at arbitrary byte boundaries, the short final segment, the pair/four-block split on
//! the decrypt side, direction typing, SP 800-38A Appendix D error propagation, and the "forward
//! cipher function only" rule of Sec 6.3 -- independently of any real cipher. The known-answer
//! tests against SP 800-38A Appendix F.3.13-F.3.18 are in the `aes` module,
//! `crypto/symmetric/tests/aes/aes_sp800_38a_cfb_tests.rs`, and the ACVP CFB128 set in
//! `aes_cfb_bc-test-data.rs` beside it.
//!
//! The toy's own conformance to [`ElectronicCodeBook`] is pinned once, by
//! `the_toy_permutation_conforms_to_the_trait` in `cbc_tests.rs`; it is the same `Toy` here, so it
//! is not re-run.

use super::common;

use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::hazmat::{BlockPermutation, ElectronicCodeBook, KeyExpansion};
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::symmetric_key::{
    BlockEncryptionKey, FromKeyMaterial, SymmetricDecryptionKey, SymmetricEncryptionKey,
};
use bouncycastle_core::traits::{
    BlockCipherEncryptor, StreamCipherDecryptor, StreamCipherEncryptor,
};
use bouncycastle_core_test_framework::from_key_material::TestFrameworkFromKeyMaterial;
use bouncycastle_core_test_framework::symmetric_ciphers::AsIV;
use bouncycastle_core_test_framework::symmetric_ciphers::TestFrameworkStreamCipher;
use bouncycastle_symmetric::BlockCipherKey;
use bouncycastle_symmetric::modes::{Blocks, CBC, CBCWorker, CFB, CFBWorker, ModeNames};
use bouncycastle_symmetric::{Decrypting, Encrypting};
use common::os_rng;
use common::{ForwardOnlyToy, SwappedFourToy, SwappedPairToy, TOY_LEN, Toy, toy_key};

type ToyCfb<'k, Dir> = CFBWorker<'k, Toy, Dir, TOY_LEN>;

type ToyCfbKey = BlockCipherKey<Toy, CFB>;

fn cfb_key() -> ToyCfbKey {
    ToyCfbKey::from_key_material(&toy_key()).expect("the toy key")
}

/// The key the worker helpers below hand out borrowed workers over; a worker cannot outlive
/// its key, so the helpers' key lives for the whole test binary.
static KEY: std::sync::LazyLock<ToyCfbKey> = std::sync::LazyLock::new(cfb_key);

fn swapped_key() -> BlockCipherKey<SwappedPairToy, CFB> {
    BlockCipherKey::from_key_material(&toy_key()).expect("the toy key")
}

fn swapped_four_key() -> BlockCipherKey<SwappedFourToy, CFB> {
    BlockCipherKey::from_key_material(&toy_key()).expect("the toy key")
}

fn forward_only_key() -> BlockCipherKey<ForwardOnlyToy, CFB> {
    BlockCipherKey::from_key_material(&toy_key()).expect("the toy key")
}

/// `do_encrypt_inplace`, by value.
fn enc(e: &mut impl StreamCipherEncryptor<TOY_LEN>, plaintext: &[u8]) -> Vec<u8> {
    let mut data = plaintext.to_vec();
    e.do_encrypt_inplace(&mut data).unwrap();
    data
}

/// `do_decrypt_inplace`, by value.
fn dec(d: &mut impl StreamCipherDecryptor<TOY_LEN>, ciphertext: &[u8]) -> Vec<u8> {
    let mut data = ciphertext.to_vec();
    d.do_decrypt_inplace(&mut data).unwrap();
    data
}

/// `do_encrypt_inplace` in `chunk`-byte calls, by value. The last call may be shorter.
fn enc_chunked(
    e: &mut impl StreamCipherEncryptor<TOY_LEN>,
    plaintext: &[u8],
    chunk: usize,
) -> Vec<u8> {
    let mut data = plaintext.to_vec();
    for piece in data.chunks_mut(chunk) {
        e.do_encrypt_inplace(piece).unwrap();
    }
    data
}

/// `do_decrypt_inplace` in `chunk`-byte calls, by value. The last call may be shorter.
fn dec_chunked(
    d: &mut impl StreamCipherDecryptor<TOY_LEN>,
    ciphertext: &[u8],
    chunk: usize,
) -> Vec<u8> {
    let mut data = ciphertext.to_vec();
    for piece in data.chunks_mut(chunk) {
        d.do_decrypt_inplace(piece).unwrap();
    }
    data
}

/// A pinned IV, so two runs are comparable. Encryption never accepts one, so it is fed through the
/// fixed-output RNG that `create_encryptor` takes.
fn pinned_iv() -> [u8; TOY_LEN] {
    core::array::from_fn(|i| 0xF0 ^ (i as u8))
}

fn pinned_rng(iv: [u8; TOY_LEN]) -> FixedSeedRNG<[u8; TOY_LEN]> {
    FixedSeedRNG::new(iv)
}

fn pinned_encryptor(iv: [u8; TOY_LEN]) -> ToyCfb<'static, Encrypting> {
    let (got, enc) = KEY.create_encryptor(&mut pinned_rng(iv)).expect("encrypt init");
    assert_eq!(got, iv, "the pinned RNG should reproduce the IV");
    enc
}

fn pinned_decryptor(iv: [u8; TOY_LEN]) -> ToyCfb<'static, Decrypting> {
    KEY.create_decryptor(&iv)
}

/// A test message of `len` bytes with no repeating structure at the block size.
fn message(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 7 + (i / TOY_LEN) * 31 + 1) as u8).collect()
}

/// The chunk sizes every "chunking must not matter" test uses: below, at, just either side of, and
/// well above the block, plus primes that never line up with it.
const CHUNKINGS: [usize; 12] = [1, 3, 5, 7, 15, 16, 17, 31, 32, 33, 64, 100];

// ---- the mode against the shared framework ------------------------------------------------

#[test]
fn cfb_conforms_to_the_stream_cipher_framework() {
    TestFrameworkStreamCipher::new()
        .test_key::<TOY_LEN, TOY_LEN, _, AsIV>(&cfb_key(), &mut os_rng());
}

// ---- the spec equations -------------------------------------------------------------------

/// CFB with `s = b` from SP 800-38A Sec 6.3, written out longhand against the raw permutation:
///
/// ```text
/// I1 = IV;  Ij = C_{j-1} (j >= 2);  Oj = CIPH_K(Ij);  Cj = Pj XOR Oj
/// ```
///
/// extended to a message that is not a whole number of blocks by the rule in the [`CFBWorker`] docs: the
/// last `r` bytes are a short segment, `C#_n = P#_n XOR MSB_{8r}(On)`, and no input block is formed
/// after it.
///
/// This is the independent reference the mode is checked against below. It uses only
/// [`BlockPermutation::encrypt_block`], because that is all the spec calls for.
fn reference_cfb(perm: &Toy, iv: [u8; TOY_LEN], input: &[u8], encrypt: bool) -> Vec<u8> {
    let mut chain = iv; // I1 = IV
    let mut out = Vec::with_capacity(input.len());
    for segment in input.chunks(TOY_LEN) {
        let mut o = chain;
        perm.encrypt_block(&mut o); // Oj = CIPH_K(Ij)
        // C#_j = P#_j XOR MSB_s(Oj): a whole block, or the leading bytes of Oj for a short segment.
        let result: Vec<u8> = segment.iter().zip(o.iter()).map(|(d, o)| d ^ o).collect();
        if segment.len() == TOY_LEN {
            // I_{j+1} is always the *ciphertext* block, whichever direction we are going.
            let cj = if encrypt { &result[..] } else { segment };
            chain.copy_from_slice(cj);
        }
        out.extend_from_slice(&result);
    }
    out
}

/// The mode must reproduce the Sec 6.3 equations exactly, in both directions, for whole blocks and
/// for a message ending in a short segment.
///
/// A reference implementation is a weak test on its own -- both could be wrong the same way -- so
/// this also pins the two anchors that follow directly from the equations and that no plausible
/// mistake preserves: `C1 = P1 XOR CIPH_K(IV)`, and encrypting an all-zero block reveals the
/// keystream block itself.
#[test]
fn the_mode_matches_the_spec_equations() {
    let iv = pinned_iv();
    let perm = <Toy as KeyExpansion<TOY_LEN>>::new(&toy_key()).unwrap();

    for len in [5 * TOY_LEN, 5 * TOY_LEN + 9, TOY_LEN - 1, 1] {
        let plaintext = message(len);

        let ct = enc(&mut pinned_encryptor(iv), &plaintext);
        assert_eq!(
            ct,
            reference_cfb(&perm, iv, &plaintext, true),
            "len {len}: encryption must match the Sec 6.3 equations"
        );

        let recovered = dec(&mut pinned_decryptor(iv), &ct);
        assert_eq!(recovered, plaintext, "len {len}: round trip");
        assert_eq!(
            recovered,
            reference_cfb(&perm, iv, &ct, false),
            "len {len}: decryption must match the Sec 6.3 equations"
        );
    }

    let plaintext = message(3 * TOY_LEN);
    let ct = enc(&mut pinned_encryptor(iv), &plaintext);

    // Anchor 1: `O1 = CIPH_K(IV)` and `C1 = P1 XOR O1`.
    let mut o1 = iv;
    perm.encrypt_block(&mut o1);
    let expected_c1: Vec<u8> =
        plaintext[..TOY_LEN].iter().zip(o1.iter()).map(|(p, o)| p ^ o).collect();
    assert_eq!(&ct[..TOY_LEN], &expected_c1[..], "C1 = P1 XOR CIPH_K(IV)");

    // Anchor 2: with `P1 = 0`, `C1 = O1`. CFB is a keystream mode, and this is what that means.
    assert_eq!(
        enc(&mut pinned_encryptor(iv), &[0u8; TOY_LEN]),
        &o1[..],
        "encrypting zero yields the keystream"
    );

    // ...and CFB is not CBC: CBC computes `CIPH_K(P1 XOR IV)`, CFB computes `P1 XOR CIPH_K(IV)`.
    let cbc_key = BlockCipherKey::<Toy, CBC<Blocks>>::from_key_material(&toy_key()).unwrap();
    let (_, mut cbc) = cbc_key.create_encryptor(&mut pinned_rng(iv)).unwrap();
    let mut cbc_c1: [u8; TOY_LEN] = plaintext[..TOY_LEN].try_into().unwrap();
    cbc.do_encrypt_blocks_inplace(cbc_c1.as_chunks_mut().0).unwrap();
    assert_ne!(&cbc_c1[..], &ct[..TOY_LEN], "CFB must not agree with CBC");
}

// ---- the short final segment --------------------------------------------------------------

/// A message that is not a whole number of blocks ends in a short segment, and its ciphertext is
/// the plaintext XOR the *leading* bytes of the output block -- `MSB_{8r}(On)` -- for every `r`.
///
/// Checked at the first segment (against `CIPH_K(IV)`) and after two whole blocks (against
/// `CIPH_K(C2)`), so both the "only segment" and "final segment" cases are covered.
#[test]
fn the_final_short_segment_is_xored_with_the_leading_keystream_bytes() {
    let iv = pinned_iv();
    let perm = <Toy as KeyExpansion<TOY_LEN>>::new(&toy_key()).unwrap();

    let mut o1 = iv;
    perm.encrypt_block(&mut o1);

    let two_blocks = message(2 * TOY_LEN);
    let two_blocks_ct = enc(&mut pinned_encryptor(iv), &two_blocks);
    let mut o3: [u8; TOY_LEN] = two_blocks_ct[TOY_LEN..].try_into().unwrap();
    perm.encrypt_block(&mut o3);

    for r in 1..TOY_LEN {
        // The only segment.
        let short = message(r);
        let ct = enc(&mut pinned_encryptor(iv), &short);
        let expected: Vec<u8> = short.iter().zip(o1.iter()).map(|(p, o)| p ^ o).collect();
        assert_eq!(ct, expected, "r = {r}: C#_1 = P#_1 XOR MSB(O1)");
        assert_eq!(dec(&mut pinned_decryptor(iv), &ct), short, "r = {r}: round trip");

        // The final segment after two whole blocks.
        let mut long = two_blocks.clone();
        long.extend_from_slice(&message(2 * TOY_LEN + r)[2 * TOY_LEN..]);
        let ct = enc(&mut pinned_encryptor(iv), &long);
        assert_eq!(
            &ct[..2 * TOY_LEN],
            &two_blocks_ct[..],
            "r = {r}: the whole blocks are unchanged"
        );
        let expected: Vec<u8> =
            long[2 * TOY_LEN..].iter().zip(o3.iter()).map(|(p, o)| p ^ o).collect();
        assert_eq!(&ct[2 * TOY_LEN..], &expected[..], "r = {r}: C#_3 = P#_3 XOR MSB(O3)");
        assert_eq!(dec(&mut pinned_decryptor(iv), &ct), long, "r = {r}: round trip");
    }
}

/// A stream cipher's ciphertext for a prefix of the message is the prefix of the ciphertext: the
/// bytes after position `k` cannot influence the bytes before it. For CFB that follows from the
/// equations -- `Oj` depends only on `C_{j-1}` -- and it is what makes the short final segment
/// well defined: truncating the message truncates the ciphertext, nothing more.
#[test]
fn the_ciphertext_of_a_prefix_is_a_prefix_of_the_ciphertext() {
    let iv = pinned_iv();
    let plaintext = message(4 * TOY_LEN + 3);
    let full = enc(&mut pinned_encryptor(iv), &plaintext);

    for k in 0..=plaintext.len() {
        let ct = enc(&mut pinned_encryptor(iv), &plaintext[..k]);
        assert_eq!(&ct[..], &full[..k], "encrypting the first {k} bytes");
        let pt = dec(&mut pinned_decryptor(iv), &full[..k]);
        assert_eq!(&pt[..], &plaintext[..k], "decrypting the first {k} bytes");
    }
}

// ---- the forward-cipher-only rule ---------------------------------------------------------

/// SP 800-38A Sec 6.3: "The *forward cipher* function is applied to each input block to produce the
/// output blocks" -- in CFB *decryption* as well as encryption.
///
/// [`ForwardOnlyToy`] panics from `decrypt_block`, `decrypt_2blocks` and `decrypt_4blocks`, so this
/// test fails loudly if either direction of the mode ever reaches the inverse cipher. Every
/// decrypt path is exercised -- the four-block, pair, single-block and byte paths -- and the result
/// is required to agree with the plain [`Toy`], otherwise the test could pass by not really
/// encrypting anything.
#[test]
fn neither_direction_uses_the_inverse_cipher() {
    let iv = pinned_iv();
    let plaintext = message(11 * TOY_LEN + 5);

    let key = forward_only_key();

    let (_, mut e) = key.create_encryptor(&mut pinned_rng(iv)).unwrap();
    let ct = enc(&mut e, &plaintext);

    // One call: two fours, then a pair, then a single, then the short segment.
    let key = forward_only_key();
    let mut d = key.create_decryptor(&iv);
    assert_eq!(dec(&mut d, &ct), plaintext, "all paths, forward cipher only");

    // Byte by byte: the byte path only.
    let key = forward_only_key();
    let mut d = key.create_decryptor(&iv);
    assert_eq!(dec_chunked(&mut d, &ct, 1), plaintext, "byte path, forward cipher only");

    // The forward-only toy must agree with the real one, or the above proves nothing.
    assert_eq!(
        enc(&mut pinned_encryptor(iv), &plaintext),
        ct,
        "the two toys must agree going forward"
    );
}

/// The decryptor must feed the **ciphertext** back, not the plaintext it just recovered.
///
/// Getting this wrong is invisible in the first block -- `O1 = CIPH_K(IV)` either way -- and wrong
/// from the second onwards. An encryptor run over ciphertext is exactly that mistake: it XORs the
/// right keystream into block 1 and then chains on its own output. So block 1 agreeing while
/// block 2 disagrees is the signature of the bug, and is what this asserts -- once for whole-block
/// calls and once byte by byte, since the two paths feed back separately.
#[test]
fn the_decryptor_chains_on_ciphertext_not_plaintext() {
    let iv = pinned_iv();
    let plaintext = message(3 * TOY_LEN);
    let ct = enc(&mut pinned_encryptor(iv), &plaintext);
    assert_ne!(
        &ct[..TOY_LEN],
        &plaintext[..TOY_LEN],
        "the two feedback choices must actually differ here"
    );

    for chunk in [3 * TOY_LEN, 1] {
        let wrong = enc_chunked(&mut pinned_encryptor(iv), &ct, chunk);
        assert_eq!(
            &wrong[..TOY_LEN],
            &plaintext[..TOY_LEN],
            "chunk {chunk}: block 1 cannot tell the two apart"
        );
        assert_ne!(
            &wrong[TOY_LEN..2 * TOY_LEN],
            &plaintext[TOY_LEN..2 * TOY_LEN],
            "chunk {chunk}: block 2 must, so the feedback source is pinned"
        );
    }
}

// ---- chaining and call sequencing --------------------------------------------------------

/// Encrypting a message must not depend on how the calls are chunked, and likewise for decryption,
/// at *byte* granularity. This is the "a sequence of calls is equivalent to one call over the
/// concatenation" contract of the trait, and for CFB it is about the input block surviving across
/// calls and, when a call ends mid-segment, the unused keystream surviving too.
///
/// Every chunking in [`CHUNKINGS`] is checked against the one-call reference in both directions,
/// and every encrypt chunking against every decrypt chunking. Chunk sizes that are not multiples
/// of the block put every call through the head-blocks-tail split with all three parts non-empty at
/// some point; 1 never reaches the block path at all; 16 and 32 never leave it.
#[test]
fn call_chunking_does_not_change_the_result() {
    let iv = pinned_iv();
    let plaintext = message(10 * TOY_LEN + 11);

    let reference = enc(&mut pinned_encryptor(iv), &plaintext);
    assert_eq!(dec(&mut pinned_decryptor(iv), &reference), plaintext);

    for &enc_chunk in &CHUNKINGS {
        let ct = enc_chunked(&mut pinned_encryptor(iv), &plaintext, enc_chunk);
        assert_eq!(ct, reference, "encrypting in {enc_chunk}-byte calls");

        for &dec_chunk in &CHUNKINGS {
            let pt = dec_chunked(&mut pinned_decryptor(iv), &ct, dec_chunk);
            assert_eq!(
                pt, plaintext,
                "encrypted in {enc_chunk}-byte calls, decrypted in {dec_chunk}-byte calls"
            );
        }
    }

    // Empty calls anywhere are no-ops, including mid-segment.
    let mut e = pinned_encryptor(iv);
    e.do_encrypt_inplace(&mut []).unwrap();
    let mut ct = plaintext.clone();
    e.do_encrypt_inplace(&mut ct[..5]).unwrap();
    e.do_encrypt_inplace(&mut []).unwrap();
    e.do_encrypt_inplace(&mut ct[5..]).unwrap();
    e.do_encrypt_inplace(&mut []).unwrap();
    assert_eq!(ct, reference, "empty calls must not disturb the state");
}

/// The same equivalence, generic over the permutation, at a length that runs the decryptor's
/// four-block batch several times over and ends every chunking on a short final segment.
///
/// `call_chunking_does_not_change_the_result` proves the property over [`Toy`] at 55 bytes. This
/// repeats it at 171 bytes, which is not a whole number of blocks, and runs it over
/// [`ForwardOnlyToy`] as well, so the chunked decryptions that reach the batch paths are shown to
/// do so without the inverse cipher. The AES coverage (the `aes` module's
/// `aes_sp800_38a_cfb_tests.rs` and `aes_cfb_bc-test-data.rs`) chunks against *published*
/// ciphertext; this is the direct single-call-versus-chunked comparison, kept free of an AES
/// dependency.
#[test]
fn chunking_matches_a_single_call_over_several_batches() {
    fn check<P, const KEY_LEN: usize>(name: &str)
    where
        P: ElectronicCodeBook<KEY_LEN, 16> + ModeNames + Clone,
    {
        let key_bytes: [u8; KEY_LEN] =
            core::array::from_fn(|i| (i as u8).wrapping_mul(31).wrapping_add(7));
        let key =
            KeyMaterial::<KEY_LEN>::from_bytes_as_type(&key_bytes, KeyType::SymmetricCipherKey)
                .expect("a valid key");
        let key = BlockCipherKey::<P, CFB>::from_key_material(&key).expect("a valid key");
        let iv: [u8; 16] = core::array::from_fn(|i| 0xC3 ^ (i as u8));
        let plaintext: Vec<u8> = (0..171).map(|i| (i * 7 + i / 16) as u8).collect();

        let encryptor = || {
            let (got, enc) =
                key.create_encryptor(&mut FixedSeedRNG::new(iv)).expect("encrypt init");
            assert_eq!(got, iv, "{name}: the pinned RNG should reproduce the IV");
            enc
        };
        let decryptor = || key.create_decryptor(&iv);

        // The reference: the whole message in one call.
        let mut reference = plaintext.clone();
        encryptor().do_encrypt_inplace(&mut reference).expect("one-call encryption");
        assert_ne!(reference, plaintext, "{name}: the data must actually be encrypted");

        // ...and the round trip of that, also in one call.
        let mut back = reference.clone();
        decryptor().do_decrypt_inplace(&mut back).expect("one-call decryption");
        assert_eq!(back, plaintext, "{name}: one-call round trip");

        for &enc_chunk in &CHUNKINGS {
            let mut ct = plaintext.clone();
            let mut e = encryptor();
            for piece in ct.chunks_mut(enc_chunk) {
                e.do_encrypt_inplace(piece).expect("chunked encryption");
            }
            assert_eq!(ct, reference, "{name}: encrypting in {enc_chunk}-byte calls");

            for &dec_chunk in &CHUNKINGS {
                let mut pt = ct.clone();
                let mut d = decryptor();
                for piece in pt.chunks_mut(dec_chunk) {
                    d.do_decrypt_inplace(piece).expect("chunked decryption");
                }
                assert_eq!(
                    pt, plaintext,
                    "{name}: encrypted in {enc_chunk}-byte calls, decrypted in {dec_chunk}-byte calls"
                );
            }
        }
    }

    check::<Toy, TOY_LEN>("Toy");
    check::<ForwardOnlyToy, TOY_LEN>("ForwardOnlyToy");
}

/// The pair path in `do_decrypt_inplace` must actually be taken, and only where a pair of whole
/// blocks sits at a segment boundary.
///
/// [`SwappedPairToy`] returns its two pair results in the wrong order while its single-block methods
/// are correct. CFB decryption pairs through `encrypt_2blocks`, so with this permutation two blocks
/// handed over together come out wrong, while the same bytes handed over one block at a time, or
/// offset by a partial segment so that no two whole blocks line up, come out right. If everything
/// came out right, the pair path would be dead code and every claim about it would be untested.
#[test]
fn the_pair_path_is_really_used() {
    let iv = pinned_iv();
    let plaintext = message(2 * TOY_LEN);

    // The correct toy round-trips.
    let ct = enc(&mut pinned_encryptor(iv), &plaintext);
    assert_eq!(dec(&mut pinned_decryptor(iv), &ct), plaintext);

    // The swapped-pair toy encrypts identically -- CFB encryption is serial and never pairs, so its
    // `encrypt_2blocks` override is not reached from the encryptor at all.
    let key = swapped_key();
    let (_, mut e) = key.create_encryptor(&mut pinned_rng(iv)).unwrap();
    assert_eq!(enc(&mut e, &plaintext), ct, "CFB encryption must not use the pair path");

    // ...but decrypting the pair together must now be wrong, because the pair path is used.
    let key = swapped_key();
    let mut d = key.create_decryptor(&iv);
    assert_ne!(dec(&mut d, &ct), plaintext, "decrypting a pair must go through encrypt_2blocks");

    // Decrypting one block at a time avoids the pair path, so it is correct even for this toy.
    let key = swapped_key();
    let mut d = key.create_decryptor(&iv);
    assert_eq!(dec_chunked(&mut d, &ct, TOY_LEN), plaintext, "the single-block path must not pair");

    // So does splitting the pair across a segment boundary: 5 bytes, then 27. The second call has
    // an 11-byte head, one whole block and no tail, so there is no pair to form.
    let key = swapped_key();
    let mut d = key.create_decryptor(&iv);
    let mut got = ct.clone();
    d.do_decrypt_inplace(&mut got[..5]).unwrap();
    d.do_decrypt_inplace(&mut got[5..]).unwrap();
    assert_eq!(got, plaintext, "a pair not at a segment boundary is not a pair");
}

/// The four-block path in `do_decrypt_inplace` must actually be taken, and only for full fours.
///
/// [`SwappedFourToy`] returns its four `encrypt_4blocks` results rotated while its pair and
/// single-block methods are correct. CFB decryption batches fours through the *forward*
/// `encrypt_4blocks`, so with this permutation five blocks handed over together decrypt wrongly
/// (four rotated, then one), while the same blocks handed over as two pairs or one at a time
/// decrypt correctly. Encryption is serial and never batches, so it is unaffected.
#[test]
fn the_four_block_path_is_really_used() {
    let iv = pinned_iv();
    let plaintext = message(5 * TOY_LEN);

    // The correct toy round-trips five blocks.
    let ct = enc(&mut pinned_encryptor(iv), &plaintext);
    assert_eq!(dec(&mut pinned_decryptor(iv), &ct), plaintext);

    // The rotated-four toy encrypts identically: CFB encryption is serial and never batches.
    let key = swapped_four_key();
    let (_, mut e) = key.create_encryptor(&mut pinned_rng(iv)).unwrap();
    assert_eq!(enc(&mut e, &plaintext), ct, "CFB encryption must not use the four path");

    // ...but five blocks together must now be wrong, because the first four go through
    // encrypt_4blocks.
    let key = swapped_four_key();
    let mut d = key.create_decryptor(&iv);
    assert_ne!(dec(&mut d, &ct), plaintext, "five blocks must go through encrypt_4blocks");

    // Pairs use the pair path only, so they are correct even for this toy...
    let key = swapped_four_key();
    let mut d = key.create_decryptor(&iv);
    assert_eq!(
        dec_chunked(&mut d, &ct, 2 * TOY_LEN),
        plaintext,
        "pairs must not use the four path"
    );

    // ...and so is one block at a time.
    let key = swapped_four_key();
    let mut d = key.create_decryptor(&iv);
    assert_eq!(
        dec_chunked(&mut d, &ct, TOY_LEN),
        plaintext,
        "the single-block path must not batch"
    );
}

/// The one-shots (`encrypt` / `decrypt`, in place) must produce exactly what the streaming API
/// produces, for a message ending in a short segment and one that does not, in both directions.
#[test]
fn one_shots_agree_with_the_streaming_api() {
    let key = cfb_key();
    let iv = pinned_iv();

    for len in [3 * TOY_LEN + 7, 4 * TOY_LEN] {
        let plaintext = message(len);
        let streamed = enc(&mut pinned_encryptor(iv), &plaintext);

        let mut buf = plaintext.clone();
        let (iv_b, _) = key.encrypt_inplace(&mut pinned_rng(iv), &mut buf).unwrap();
        assert_eq!(iv_b, iv);
        assert_eq!(buf, streamed, "len {len}: one-shot must equal streaming");
        key.decrypt_inplace(&iv, &mut buf).unwrap();
        assert_eq!(buf, plaintext);

        // The OS-RNG variant round-trips too.
        let mut buf = plaintext.clone();
        let (iv_fresh, _) = key.encrypt_inplace(&mut os_rng(), &mut buf).unwrap();
        assert_ne!(buf, plaintext);
        key.decrypt_inplace(&iv_fresh, &mut buf).unwrap();
        assert_eq!(buf, plaintext);
    }
}

// ---- SP 800-38A Appendix D error propagation ---------------------------------------------

/// The parts of Appendix D that follow from the equations and hold for *any* permutation.
///
/// Table D.2 for CFB: a bit error in `Cj` gives "SBE in the decryption of `Cj`" -- specific bit
/// errors, i.e. the same bit positions -- because `Pj = Cj XOR Oj` and `Oj = CIPH_K(C_{j-1})` does
/// not depend on `Cj` at all. Earlier blocks are untouched, and with `s = b` the damage reaches
/// exactly one block further (`Cj+1`, since `b/s = 1`). A bit error in the short final segment is
/// the same story with nothing after it: the same bit of the same segment, and nothing else.
#[test]
fn a_ciphertext_bit_error_flips_exactly_that_bit_of_its_own_block() {
    let iv = pinned_iv();
    let plaintext = message(4 * TOY_LEN + 5);
    let ct = enc(&mut pinned_encryptor(iv), &plaintext);

    // Every bit of C2, so the SBE claim is checked exhaustively rather than at one position.
    for byte in TOY_LEN..2 * TOY_LEN {
        for bit in 0..8 {
            let mut corrupt = ct.clone();
            corrupt[byte] ^= 1 << bit;
            let got = dec(&mut pinned_decryptor(iv), &corrupt);

            assert_eq!(&got[..TOY_LEN], &plaintext[..TOY_LEN], "P1 depends only on the IV and C1");

            let mut expected_p2 = plaintext[TOY_LEN..2 * TOY_LEN].to_vec();
            expected_p2[byte - TOY_LEN] ^= 1 << bit;
            assert_eq!(
                &got[TOY_LEN..2 * TOY_LEN],
                &expected_p2[..],
                "C2 byte {byte} bit {bit}: exactly that bit of P2 should change"
            );

            assert_ne!(
                &got[2 * TOY_LEN..3 * TOY_LEN],
                &plaintext[2 * TOY_LEN..3 * TOY_LEN],
                "P3 comes from CIPH_K of the corrupted C2"
            );
            assert_eq!(
                &got[3 * TOY_LEN..],
                &plaintext[3 * TOY_LEN..],
                "P4 and the final segment are unaffected: b/s = 1, so damage stops at P3"
            );
        }
    }

    // Every bit of the short final segment.
    for byte in 4 * TOY_LEN..plaintext.len() {
        for bit in 0..8 {
            let mut corrupt = ct.clone();
            corrupt[byte] ^= 1 << bit;
            let got = dec(&mut pinned_decryptor(iv), &corrupt);
            let mut expected = plaintext.clone();
            expected[byte] ^= 1 << bit;
            assert_eq!(
                got, expected,
                "final segment byte {byte} bit {bit}: exactly that bit, and nothing else"
            );
        }
    }
}

/// Appendix D for a corrupted IV under CFB with `s = b`: the damage is confined to `P1` -- "a bit
/// error in the ith most significant bit position affects the decryptions of the first i/s
/// (rounding up) ciphertext segments", which is one segment for every `i` -- and, unlike CBC, the
/// IV goes through the cipher before it reaches the plaintext, so the error is not flipped in
/// place. Table D.2 calls the result "RBE", random bit errors: that spread is the block cipher's
/// diffusion, not the mode's, and [`Toy`] (which permutes each byte independently) cannot show it
/// and this does not claim it.
///
/// What the toy makes exact instead: the flipped IV bit comes out of `P1` in the same byte but
/// moved by the toy's `rotate_left(1)`, every other byte of `P1` is untouched, and `P2` onwards is
/// exactly right. Under CBC the same corruption flips *exactly* the corresponding bit of `P1`
/// (Appendix D, and `an_iv_bit_error_flips_exactly_that_bit_of_the_first_block` in
/// `cbc_tests.rs`); confusing the two would be a real bug, and the rotated bit is what catches it.
#[test]
fn an_iv_bit_error_damages_only_the_first_block_through_the_cipher() {
    const LEN: usize = TOY_LEN;
    let iv = pinned_iv();
    let plaintext = [[0x00u8; LEN], [0x11u8; LEN], [0x22u8; LEN]];

    let mut ct = plaintext;
    pinned_encryptor(iv).do_encrypt_inplace(ct.as_flattened_mut()).unwrap();

    let mut first_blocks = std::collections::BTreeSet::new();

    for byte in 0..LEN {
        for bit in 0..8 {
            let flip = 1u8 << bit;
            let mut corrupt_iv = iv;
            corrupt_iv[byte] ^= flip;

            let mut got = ct;
            pinned_decryptor(corrupt_iv).do_decrypt_inplace(got.as_flattened_mut()).unwrap();

            // Only P1 is affected: `I2 = C1`, which the corruption did not touch.
            assert_eq!(got[1], plaintext[1], "IV byte {byte} bit {bit}: P2 must be unaffected");
            assert_eq!(got[2], plaintext[2], "IV byte {byte} bit {bit}: P3 must be unaffected");

            // ...and within P1 the error went through the cipher: the toy's per-byte function
            // rotates the flipped bit one place, so it lands in the same byte at a different
            // position, which is exactly what CBC's in-place flip would not do.
            let mut expected = plaintext[0];
            expected[byte] ^= flip.rotate_left(1);
            assert_eq!(
                got[0], expected,
                "IV byte {byte} bit {bit}: P1 should carry the flip through the toy's rotation"
            );
            let mut cbc_style = plaintext[0];
            cbc_style[byte] ^= flip;
            assert_ne!(got[0], cbc_style, "CFB must not behave like CBC for a corrupted IV");

            assert!(first_blocks.insert(got[0]), "distinct IVs should give distinct P1");
        }
    }

    assert_eq!(first_blocks.len(), LEN * 8, "every corrupted IV should have been tried");
}

// ---- IV handling -------------------------------------------------------------------------

/// Two encryption flows under the same key must not reuse an IV. The framework checks this too;
/// repeated here because a repeated IV is worse for CFB than for CBC -- it leaks the XOR of the two
/// plaintexts, not merely their equality (see the `modes` docs, "Key, IV reuse and content
/// limits").
#[test]
fn each_encryption_gets_a_fresh_iv() {
    let key = cfb_key();
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..64 {
        let (iv, _) = key.create_encryptor(&mut os_rng()).unwrap();
        assert!(seen.insert(iv), "IV repeated across encryptions: {iv:02x?}");
    }
}

/// Identical plaintext under the same key must give different ciphertext, because the IV differs.
#[test]
fn identical_plaintext_gives_different_ciphertext() {
    let key = cfb_key();
    let plaintext = [0x77u8; 2 * TOY_LEN];

    let mut first = plaintext;
    key.encrypt_inplace(&mut os_rng(), &mut first).unwrap();
    let mut second = plaintext;
    key.encrypt_inplace(&mut os_rng(), &mut second).unwrap();
    assert_ne!(first, second);

    // ...and, within one message, two identical plaintext blocks must not give identical ciphertext
    // blocks either, because the keystream block differs.
    assert_ne!(
        first[..TOY_LEN],
        first[TOY_LEN..],
        "feedback should break the ECB pattern within a message"
    );
}

// ---- key handling ------------------------------------------------------------------------

/// The key's construction suite: the type, binding and strength policy of `from_key_material`.
#[test]
fn the_key_enforces_the_material_policy() {
    TestFrameworkFromKeyMaterial::new()
        .test::<TOY_LEN, ToyCfbKey>(Toy::CFB_ALG_NAME, SecurityStrength::_128bit);
}

// ---- every length, no padding ------------------------------------------------------------

/// CFB is a stream cipher: every length round-trips, the ciphertext is exactly as long as the
/// plaintext, and no padding layer is involved. Every length from empty to just past three blocks
/// covers the empty message, a lone short segment, exact multiples and every partial final segment.
#[test]
fn every_length_round_trips_without_padding() {
    let key = cfb_key();
    for len in 0..=(3 * TOY_LEN + 1) {
        let plaintext = message(len);
        let mut data = plaintext.clone();
        let (iv, n) = key.encrypt_inplace(&mut os_rng(), &mut data).expect("encryption");
        assert_eq!(n, len, "len {len}: encrypt must report the number of bytes written");
        assert_eq!(data.len(), len, "len {len}: the ciphertext is as long as the plaintext");
        // Only meaningful once the message is long enough that agreeing with the keystream by
        // chance is negligible: a 1-byte message coincides with its own ciphertext whenever the
        // single keystream byte is zero, which a fresh random IV makes happen about once in 256
        // runs. At 8 bytes the odds are 2^-64. (This is why the assertion is guarded rather than
        // dropped: it is worth making, just not at every length.)
        if len >= 8 {
            assert_ne!(data, plaintext, "len {len}: the data must actually be encrypted");
        }
        key.decrypt_inplace(&iv, &mut data).expect("decryption");
        assert_eq!(data, plaintext, "len {len}: round trip");
    }
}

// ---- memory ------------------------------------------------------------------------------

/// Pins the "Memory Usage" statement in the module docs -- the state is a reference to the
/// permutation, one block and a byte count -- and the claim that CFB costs one `usize` more than
/// CBC: the block that is `Ij`, `Oj` and `I_{j+1}` in turn, plus the count of how much of it has
/// been used.
#[test]
fn sizes_match_the_documented_memory_table() {
    use core::mem::size_of;

    // The general rule the docs state.
    assert_eq!(size_of::<ToyCfb<Encrypting>>(), size_of::<&Toy>() + TOY_LEN + size_of::<usize>());

    // The direction marker is free, and does not change the layout.
    assert_eq!(size_of::<ToyCfb<Encrypting>>(), size_of::<ToyCfb<Decrypting>>());

    // The docs say CFB is one `usize` bigger than CBC.
    assert_eq!(
        size_of::<ToyCfb<Encrypting>>(),
        size_of::<CBCWorker<'_, Toy, Encrypting, TOY_LEN>>() + size_of::<usize>()
    );
}
