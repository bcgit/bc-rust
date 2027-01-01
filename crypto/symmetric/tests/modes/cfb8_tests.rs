//! Structural tests for CFB8, driven by a toy permutation.
//!
//! These check the properties of the *mode* -- the shift register, the one-byte segment, call
//! sequencing at arbitrary byte boundaries, the batch split on the decrypt side, direction typing,
//! SP 800-38A Appendix D error propagation, and the "forward cipher function only" rule of
//! Sec 6.3 -- independently of any real cipher. The known-answer tests against SP 800-38A
//! Appendix F.3.7-F.3.12 are in the `aes` module, `crypto/symmetric/tests/aes/aes_sp800_38a_cfb8_tests.rs`, and
//! the ACVP CFB8 set in `aes_cfb8_bc-test-data.rs` beside it.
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
    FromKeyMaterial, SymmetricDecryptionKey, SymmetricEncryptionKey,
};
use bouncycastle_core::traits::{StreamCipherDecryptor, StreamCipherEncryptor};
use bouncycastle_core_test_framework::from_key_material::TestFrameworkFromKeyMaterial;
use bouncycastle_core_test_framework::symmetric_ciphers::AsIV;
use bouncycastle_core_test_framework::symmetric_ciphers::TestFrameworkStreamCipher;
use bouncycastle_symmetric::BlockCipherKey;
use bouncycastle_symmetric::modes::{CFB, CFB8, CFB8Worker, ModeNames};
use bouncycastle_symmetric::{Decrypting, Encrypting};
use common::os_rng;
use common::{ForwardOnlyToy, SwappedFourToy, SwappedPairToy, TOY_LEN, Toy, toy_key};

type ToyCfb8<'k, Dir> = CFB8Worker<'k, Toy, Dir, TOY_LEN>;

type ToyCfb8Key = BlockCipherKey<Toy, CFB8>;

fn cfb8_key() -> ToyCfb8Key {
    ToyCfb8Key::from_key_material(&toy_key()).expect("the toy key")
}

/// The key the worker helpers below hand out borrowed workers over; a worker cannot outlive
/// its key, so the helpers' key lives for the whole test binary.
static KEY: std::sync::LazyLock<ToyCfb8Key> = std::sync::LazyLock::new(cfb8_key);

fn swapped_key() -> BlockCipherKey<SwappedPairToy, CFB8> {
    BlockCipherKey::from_key_material(&toy_key()).expect("the toy key")
}

fn swapped_four_key() -> BlockCipherKey<SwappedFourToy, CFB8> {
    BlockCipherKey::from_key_material(&toy_key()).expect("the toy key")
}

fn forward_only_key() -> BlockCipherKey<ForwardOnlyToy, CFB8> {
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

fn pinned_encryptor(iv: [u8; TOY_LEN]) -> ToyCfb8<'static, Encrypting> {
    let (got, enc) = KEY.create_encryptor(&mut pinned_rng(iv)).expect("encrypt init");
    assert_eq!(got, iv, "the pinned RNG should reproduce the IV");
    enc
}

fn pinned_decryptor(iv: [u8; TOY_LEN]) -> ToyCfb8<'static, Decrypting> {
    KEY.create_decryptor(&iv)
}

/// A test message of `len` bytes with no repeating structure at the block size.
fn message(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 7 + (i / TOY_LEN) * 31 + 1) as u8).collect()
}

/// The chunk sizes every "chunking must not matter" test uses: below, at, either side of and above
/// both the 8-byte batch and the 16-byte block.
const CHUNKINGS: [usize; 11] = [1, 2, 3, 7, 8, 9, 15, 16, 17, 32, 100];

// ---- the mode against the shared framework ------------------------------------------------

#[test]
fn cfb8_conforms_to_the_stream_cipher_framework() {
    TestFrameworkStreamCipher::new()
        .test_key::<TOY_LEN, TOY_LEN, _, AsIV>(&cfb8_key(), &mut os_rng());
}

// ---- the spec equations -------------------------------------------------------------------

/// CFB with `s = 8` from SP 800-38A Sec 6.3, written out longhand against the raw permutation:
///
/// ```text
/// I1 = IV;  Ij = LSB_{b-8}(I_{j-1}) | C_{j-1};  Oj = CIPH_K(Ij);  Cj = Pj XOR MSB_8(Oj)
/// ```
///
/// The shift is written here as an explicit copy of `Ij[1..]` followed by the ciphertext byte, so
/// it is an independent statement of the rule rather than a second call to the same `rotate_left`
/// the implementation uses.
///
/// This is the independent reference the mode is checked against below. It uses only
/// [`BlockPermutation::encrypt_block`], because that is all the spec calls for.
fn reference_cfb8(perm: &Toy, iv: [u8; TOY_LEN], input: &[u8], encrypt: bool) -> Vec<u8> {
    let mut chain = iv; // I1 = IV
    let mut out = Vec::with_capacity(input.len());
    for &byte in input {
        let mut o = chain;
        perm.encrypt_block(&mut o); // Oj = CIPH_K(Ij)
        let result = byte ^ o[0]; // Cj = Pj XOR MSB_8(Oj)

        // I_{j+1} = LSB_{b-8}(Ij) | C#_j -- always the *ciphertext* byte, whichever direction.
        let cj = if encrypt { result } else { byte };
        let mut next = [0u8; TOY_LEN];
        next[..TOY_LEN - 1].copy_from_slice(&chain[1..]);
        next[TOY_LEN - 1] = cj;
        chain = next;

        out.push(result);
    }
    out
}

/// The mode must reproduce the Sec 6.3 `s = 8` equations exactly, in both directions, at lengths
/// either side of the shift register's own width.
///
/// A reference implementation is a weak test on its own -- both could be wrong the same way -- so
/// this also pins the anchors that follow directly from the equations and that no plausible
/// mistake preserves: `C1 = P1 XOR MSB_8(CIPH_K(IV))`, and the second input block.
#[test]
fn the_mode_matches_the_spec_equations() {
    let iv = pinned_iv();
    let perm = <Toy as KeyExpansion<TOY_LEN>>::new(&toy_key()).unwrap();

    for len in [1, 2, TOY_LEN - 1, TOY_LEN, TOY_LEN + 1, 3 * TOY_LEN + 5] {
        let plaintext = message(len);

        let ct = enc(&mut pinned_encryptor(iv), &plaintext);
        assert_eq!(
            ct,
            reference_cfb8(&perm, iv, &plaintext, true),
            "len {len}: encryption must match the Sec 6.3 equations at s = 8"
        );

        let recovered = dec(&mut pinned_decryptor(iv), &ct);
        assert_eq!(recovered, plaintext, "len {len}: round trip");
        assert_eq!(
            recovered,
            reference_cfb8(&perm, iv, &ct, false),
            "len {len}: decryption must match the Sec 6.3 equations at s = 8"
        );
    }

    let plaintext = message(4);
    let ct = enc(&mut pinned_encryptor(iv), &plaintext);

    // Anchor 1: `O1 = CIPH_K(IV)` and `C1 = P1 XOR MSB_8(O1)` -- the *first* byte of the output
    // block, the other b - 8 bits discarded.
    let mut o1 = iv;
    perm.encrypt_block(&mut o1);
    assert_eq!(ct[0], plaintext[0] ^ o1[0], "C1 = P1 XOR MSB_8(CIPH_K(IV))");

    // Anchor 2: `I2 = LSB_{b-8}(IV) | C1`, i.e. the IV without its leading byte, then C1.
    let mut i2 = [0u8; TOY_LEN];
    i2[..TOY_LEN - 1].copy_from_slice(&iv[1..]);
    i2[TOY_LEN - 1] = ct[0];
    let mut o2 = i2;
    perm.encrypt_block(&mut o2);
    assert_eq!(ct[1], plaintext[1] ^ o2[0], "C2 = P2 XOR MSB_8(CIPH_K(LSB(IV) | C1))");

    // Anchor 3: with `P = 0`, the ciphertext is the keystream itself.
    assert_eq!(
        enc(&mut pinned_encryptor(iv), &[0u8; 2]),
        vec![o1[0], {
            let mut i = [0u8; TOY_LEN];
            i[..TOY_LEN - 1].copy_from_slice(&iv[1..]);
            i[TOY_LEN - 1] = o1[0];
            let mut o = i;
            perm.encrypt_block(&mut o);
            o[0]
        }],
        "encrypting zero yields the keystream"
    );
}

/// CFB8 and CFB128 are different, non-interoperable modes, and they differ from the very first
/// byte: with `s = b` the whole output block is used and the next input block is the ciphertext
/// block, whereas with `s = 8` one byte is used and the register shifts.
///
/// The first byte of ciphertext is the same in both -- `P1 XOR MSB_8(CIPH_K(IV))` either way -- and
/// everything from the second byte differs. That is the sharp statement of "not a variant", and it
/// is what catches a CFB8 that has quietly become CFB128 or vice versa.
#[test]
fn cfb8_is_not_cfb128() {
    let key = cfb8_key();
    let iv = pinned_iv();
    let plaintext = message(2 * TOY_LEN);

    let cfb8 = enc(&mut pinned_encryptor(iv), &plaintext);

    let cfb128_key = BlockCipherKey::<Toy, CFB>::from_key_material(&toy_key()).unwrap();
    let (got, mut cfb) = cfb128_key.create_encryptor(&mut pinned_rng(iv)).unwrap();
    assert_eq!(got, iv);
    let mut cfb128 = plaintext.clone();
    cfb.do_encrypt_inplace(&mut cfb128).unwrap();

    assert_eq!(cfb8[0], cfb128[0], "both modes start O1 = CIPH_K(IV), so C1 agrees");
    assert_ne!(cfb8[1..], cfb128[1..], "everything after the first byte must differ");

    // ...and neither can decrypt the other's ciphertext.
    let mut wrong = cfb128.clone();
    key.decrypt_inplace(&iv, &mut wrong).unwrap();
    assert_ne!(wrong, plaintext, "CFB8 must not decrypt a CFB128 ciphertext");

    let mut wrong = cfb8.clone();
    cfb128_key.decrypt_inplace(&iv, &mut wrong).unwrap();
    assert_ne!(wrong, plaintext, "CFB128 must not decrypt a CFB8 ciphertext");
}

/// A stream cipher's ciphertext for a prefix of the message is the prefix of the ciphertext.
#[test]
fn the_ciphertext_of_a_prefix_is_a_prefix_of_the_ciphertext() {
    let iv = pinned_iv();
    let plaintext = message(2 * TOY_LEN + 3);
    let full = enc(&mut pinned_encryptor(iv), &plaintext);

    for k in 0..=plaintext.len() {
        assert_eq!(
            enc(&mut pinned_encryptor(iv), &plaintext[..k]),
            full[..k],
            "encrypting the first {k} bytes"
        );
        assert_eq!(
            dec(&mut pinned_decryptor(iv), &full[..k]),
            plaintext[..k],
            "decrypting the first {k} bytes"
        );
    }
}

// ---- the forward-cipher-only rule ---------------------------------------------------------

/// SP 800-38A Sec 6.3: "The *forward cipher* function is applied to each input block to produce the
/// output blocks" -- in CFB *decryption* as well as encryption.
///
/// [`ForwardOnlyToy`] panics from `decrypt_block`, `decrypt_2blocks` and `decrypt_4blocks`, so this
/// test fails loudly if either direction of the mode ever reaches the inverse cipher. Every decrypt
/// path is exercised -- fours, pairs and single bytes -- and the result is required to agree with
/// the plain [`Toy`], otherwise the test could pass by not really encrypting anything.
#[test]
fn neither_direction_uses_the_inverse_cipher() {
    let iv = pinned_iv();
    let plaintext = message(19);

    let key = forward_only_key();

    let (_, mut e) = key.create_encryptor(&mut pinned_rng(iv)).unwrap();
    let ct = enc(&mut e, &plaintext);

    // One call: four fours, then a pair, then a single byte.
    let key = forward_only_key();
    let mut d = key.create_decryptor(&iv);
    assert_eq!(dec(&mut d, &ct), plaintext, "all paths, forward cipher only");

    // Byte by byte: the single-byte path only.
    let key = forward_only_key();
    let mut d = key.create_decryptor(&iv);
    assert_eq!(dec_chunked(&mut d, &ct, 1), plaintext, "single-byte path, forward cipher only");

    // The forward-only toy must agree with the real one, or the above proves nothing.
    assert_eq!(
        enc(&mut pinned_encryptor(iv), &plaintext),
        ct,
        "the two toys must agree going forward"
    );
}

/// The decryptor must shift the **ciphertext** byte into the register, not the plaintext it just
/// recovered.
///
/// Getting this wrong is invisible in the first byte -- `O1 = CIPH_K(IV)` either way -- and wrong
/// from the second onwards. An encryptor run over ciphertext is exactly that mistake, so byte 1
/// agreeing while byte 2 disagrees is the signature of the bug, and is what this asserts.
#[test]
fn the_decryptor_shifts_in_ciphertext_not_plaintext() {
    let iv = pinned_iv();
    let plaintext = message(2 * TOY_LEN);
    let ct = enc(&mut pinned_encryptor(iv), &plaintext);
    assert_ne!(ct[0], plaintext[0], "the two feedback choices must actually differ here");

    let wrong = enc(&mut pinned_encryptor(iv), &ct);
    assert_eq!(wrong[0], plaintext[0], "byte 1 cannot tell the two apart");
    assert_ne!(wrong[1..], plaintext[1..], "byte 2 onwards must, so the feedback source is pinned");
}

// ---- chaining and call sequencing --------------------------------------------------------

/// Encrypting a message must not depend on how the calls are chunked, and likewise for decryption,
/// at byte granularity. Every chunking in [`CHUNKINGS`] is checked against the one-call reference in
/// both directions, and every encrypt chunking against every decrypt chunking.
///
/// For CFB8 the decrypt side is where this bites: chunk sizes that are not multiples of 4 leave the
/// four-byte batch loop with a different remainder each call, so the register has to carry across
/// calls correctly for every alignment.
#[test]
fn call_chunking_does_not_change_the_result() {
    let iv = pinned_iv();
    let plaintext = message(3 * TOY_LEN + 7);

    let reference = enc(&mut pinned_encryptor(iv), &plaintext);
    assert_eq!(dec(&mut pinned_decryptor(iv), &reference), plaintext);

    for &enc_chunk in &CHUNKINGS {
        let mut ct = plaintext.clone();
        let mut e = pinned_encryptor(iv);
        for piece in ct.chunks_mut(enc_chunk) {
            e.do_encrypt_inplace(piece).unwrap();
        }
        assert_eq!(ct, reference, "encrypting in {enc_chunk}-byte calls");

        for &dec_chunk in &CHUNKINGS {
            let pt = dec_chunked(&mut pinned_decryptor(iv), &ct, dec_chunk);
            assert_eq!(
                pt, plaintext,
                "encrypted in {enc_chunk}-byte calls, decrypted in {dec_chunk}-byte calls"
            );
        }
    }

    // Empty calls anywhere are no-ops.
    let mut e = pinned_encryptor(iv);
    e.do_encrypt_inplace(&mut []).unwrap();
    let mut ct = plaintext.clone();
    e.do_encrypt_inplace(&mut ct[..5]).unwrap();
    e.do_encrypt_inplace(&mut []).unwrap();
    e.do_encrypt_inplace(&mut ct[5..]).unwrap();
    e.do_encrypt_inplace(&mut []).unwrap();
    assert_eq!(ct, reference, "empty calls must not disturb the state");
}

/// The same equivalence, generic over the permutation, at a length that leaves the decrypt-side
/// batch loop with a different remainder under every chunking.
///
/// `call_chunking_does_not_change_the_result` proves the property over [`Toy`] at 55 bytes. This
/// repeats it at 171 bytes, which is 42 four-byte batches and a 3-byte tail, and runs it over
/// [`ForwardOnlyToy`] as well, so the chunked decryptions that reach the batch paths are shown to
/// do so without the inverse cipher. The AES coverage (the `aes` module's
/// `aes_sp800_38a_cfb8_tests.rs` and `aes_cfb8_bc-test-data.rs`) chunks against *published*
/// ciphertext; this is the direct single-call-versus-chunked comparison, kept free of an AES
/// dependency.
#[test]
fn chunking_matches_a_single_call_at_every_batch_remainder() {
    fn check<P, const KEY_LEN: usize>(name: &str)
    where
        P: ElectronicCodeBook<KEY_LEN, 16> + ModeNames + Clone,
    {
        let key_bytes: [u8; KEY_LEN] =
            core::array::from_fn(|i| (i as u8).wrapping_mul(31).wrapping_add(7));
        let key =
            KeyMaterial::<KEY_LEN>::from_bytes_as_type(&key_bytes, KeyType::SymmetricCipherKey)
                .expect("a valid key");
        let key = BlockCipherKey::<P, CFB8>::from_key_material(&key).expect("a valid key");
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

/// The pair path in `do_decrypt_inplace` must actually be taken.
///
/// [`SwappedPairToy`] returns its two pair results in the wrong order while its single-block method
/// is correct. CFB8 decryption batches through `encrypt_2blocks`, so with this permutation six
/// bytes handed over together come out wrong while the same bytes one at a time come out right.
///
/// Two, not four: [`SwappedPairToy`]'s `encrypt_4blocks` is two `encrypt_2blocks` calls, so four
/// bytes would also be wrong and would not distinguish the two paths.
#[test]
fn the_pair_path_is_really_used() {
    let iv = pinned_iv();
    let plaintext = message(2);

    // The correct toy round-trips.
    let ct = enc(&mut pinned_encryptor(iv), &plaintext);
    assert_eq!(dec(&mut pinned_decryptor(iv), &ct), plaintext);

    // The swapped-pair toy encrypts identically -- CFB8 encryption is serial and never batches.
    let key = swapped_key();
    let (_, mut e) = key.create_encryptor(&mut pinned_rng(iv)).unwrap();
    assert_eq!(enc(&mut e, &plaintext), ct, "CFB8 encryption must not use the pair path");

    // ...but decrypting two bytes together must now be wrong, because the pair path is used.
    let key = swapped_key();
    let mut d = key.create_decryptor(&iv);
    assert_ne!(dec(&mut d, &ct), plaintext, "a pair must go through encrypt_2blocks");

    // One byte at a time avoids the pair path, so it is correct even for this toy.
    let key = swapped_key();
    let mut d = key.create_decryptor(&iv);
    assert_eq!(dec_chunked(&mut d, &ct, 1), plaintext, "the single-byte path must not pair");
}

/// The four-byte batch path in `do_decrypt_inplace` must actually be taken, and only for full
/// fours.
///
/// [`SwappedFourToy`] returns its four `encrypt_4blocks` results rotated while its pair and
/// single-block methods are correct. So five bytes handed over together decrypt wrongly (four
/// batched, then one), while two bytes (a pair) or one at a time decrypt correctly.
#[test]
fn the_four_byte_path_is_really_used() {
    let iv = pinned_iv();
    let plaintext = message(5);

    let ct = enc(&mut pinned_encryptor(iv), &plaintext);
    assert_eq!(dec(&mut pinned_decryptor(iv), &ct), plaintext);

    // The rotated-four toy encrypts identically: CFB8 encryption is serial and never batches.
    let key = swapped_four_key();
    let (_, mut e) = key.create_encryptor(&mut pinned_rng(iv)).unwrap();
    assert_eq!(enc(&mut e, &plaintext), ct, "CFB8 encryption must not use the four path");

    // ...but five bytes together must now be wrong, because the first four go through
    // encrypt_4blocks.
    let key = swapped_four_key();
    let mut d = key.create_decryptor(&iv);
    assert_ne!(dec(&mut d, &ct), plaintext, "five bytes must go through encrypt_4blocks");

    // Two bytes use the pair path only, so they are correct even for this toy...
    let two = &ct[..2];
    let key = swapped_four_key();
    let mut d = key.create_decryptor(&iv);
    assert_eq!(dec(&mut d, two), plaintext[..2], "pairs must not use the four path");

    // ...and so is one byte at a time.
    let key = swapped_four_key();
    let mut d = key.create_decryptor(&iv);
    assert_eq!(dec_chunked(&mut d, &ct, 1), plaintext, "the single-byte path must not batch");
}

/// The one-shots must produce exactly what the streaming API produces.
#[test]
fn one_shots_agree_with_the_streaming_api() {
    let key = cfb8_key();
    let iv = pinned_iv();

    for len in [1, 9, 2 * TOY_LEN + 3] {
        let plaintext = message(len);
        let streamed = enc(&mut pinned_encryptor(iv), &plaintext);

        let mut buf = plaintext.clone();
        let (iv_b, _) = key.encrypt_inplace(&mut pinned_rng(iv), &mut buf).unwrap();
        assert_eq!(iv_b, iv);
        assert_eq!(buf, streamed, "len {len}: one-shot must equal streaming");
        key.decrypt_inplace(&iv, &mut buf).unwrap();
        assert_eq!(buf, plaintext);

        // The OS-RNG variant round-trips too. Whether the ciphertext *differs* from the plaintext
        // is only worth asserting once the message is long enough that coinciding with the
        // keystream by chance is negligible -- see `every_length_round_trips_without_padding`.
        let mut buf = plaintext.clone();
        let (iv_fresh, _) = key.encrypt_inplace(&mut os_rng(), &mut buf).unwrap();
        if len >= 8 {
            assert_ne!(buf, plaintext);
        }
        key.decrypt_inplace(&iv_fresh, &mut buf).unwrap();
        assert_eq!(buf, plaintext);
    }
}

// ---- SP 800-38A Appendix D error propagation ---------------------------------------------

/// Appendix D, Table D.2 for CFB: a bit error in `Cj` gives "SBE in the decryption of `Cj`" plus
/// "RBE in the decryption of `Cj+1`,...,`Cj+b/s`". With `s = 8` on a 16-byte block, `b/s` is **16**:
/// the corrupted byte enters the shift register at its tail, moves one place per segment and
/// leaves after 16, so byte `j + 16` is the last one it can touch and byte `j + 17` onwards is
/// **exactly correct** again. That self-synchronisation is the property CFB8 is chosen for.
///
/// `Toy` permutes each byte of the register independently, so a segment's keystream byte depends
/// on the register's *leading* byte alone. The damage is therefore not spread across the window --
/// "RBE" is the block cipher's diffusion, not the mode's -- but lands entirely on byte `j + 16`,
/// where the corrupted byte has reached the front, and lands there as exactly `rotate_left(1)` of
/// the flipped bit, the toy's per-byte function. That makes the window's far edge exact arithmetic
/// rather than a statistical claim: `j + 16` is damaged and `j + 17` is not, so the width is `b/s`
/// and not one less. `a_ciphertext_bit_error_flips_exactly_that_bit_of_its_own_byte` pins the
/// near edge and the bound at several `j`; this one pins the far edge.
#[test]
fn a_ciphertext_bit_error_damages_exactly_sixteen_following_bytes() {
    let iv = pinned_iv();
    let plaintext = message(3 * TOY_LEN);
    let ct = enc(&mut pinned_encryptor(iv), &plaintext);

    // Byte 8, so there is a clean prefix, the full 16-byte window and a clean tail.
    const J: usize = 8;
    for bit in 0..8 {
        let flip = 1u8 << bit;
        let mut corrupt = ct.clone();
        corrupt[J] ^= flip;
        let got = dec(&mut pinned_decryptor(iv), &corrupt);

        assert_eq!(&got[..J], &plaintext[..J], "bit {bit}: earlier bytes are unaffected");
        assert_eq!(
            got[J],
            plaintext[J] ^ flip,
            "bit {bit}: SBE -- exactly the flipped bit, in the targeted byte"
        );
        // Bytes j + 1 ..= j + 15: the corrupted byte is in the register but not yet at its front,
        // which is all the toy's keystream byte reads, so these come out untouched. A real cipher
        // randomises them; the toy cannot show that, and this does not claim it.
        assert_eq!(
            &got[J + 1..J + TOY_LEN],
            &plaintext[J + 1..J + TOY_LEN],
            "bit {bit}: the byte-local toy damages nothing until the corrupted byte leads the register"
        );
        // Byte j + 16: the corrupted byte is now the register's leading byte, so the keystream
        // byte is off by exactly the toy's rotation of the flip.
        assert_eq!(
            got[J + TOY_LEN],
            plaintext[J + TOY_LEN] ^ flip.rotate_left(1),
            "bit {bit}: byte j + b/s is the last one damaged, by exactly rotate_left(1) of the flip"
        );
        // ...and then it resynchronises, exactly.
        assert_eq!(
            &got[J + TOY_LEN + 1..],
            &plaintext[J + TOY_LEN + 1..],
            "bit {bit}: byte j + 17 onwards must be exactly right again"
        );
    }
}

/// The same claim in the direction that needs no cipher diffusion, and so holds for *any*
/// permutation: the damage window is bounded by `b/s` segments, and the SBE lands in the targeted
/// byte. With the toy this is exact arithmetic rather than a statistical argument.
#[test]
fn a_ciphertext_bit_error_flips_exactly_that_bit_of_its_own_byte() {
    let iv = pinned_iv();
    let plaintext = message(3 * TOY_LEN);
    let ct = enc(&mut pinned_encryptor(iv), &plaintext);

    for j in [0usize, 1, 5, TOY_LEN, 2 * TOY_LEN] {
        for bit in 0..8 {
            let mut corrupt = ct.clone();
            corrupt[j] ^= 1 << bit;
            let got = dec(&mut pinned_decryptor(iv), &corrupt);

            assert_eq!(&got[..j], &plaintext[..j], "byte {j} bit {bit}: earlier bytes unaffected");
            assert_eq!(
                got[j],
                plaintext[j] ^ (1 << bit),
                "byte {j} bit {bit}: exactly that bit of that byte"
            );
            // Damage cannot reach past b/s = TOY_LEN segments.
            let resync = core::cmp::min(j + 1 + TOY_LEN, plaintext.len());
            assert_eq!(
                &got[resync..],
                &plaintext[resync..],
                "byte {j} bit {bit}: must resynchronise after b/s = {TOY_LEN} segments"
            );
        }
    }
}

// ---- IV handling -------------------------------------------------------------------------

/// Two encryption flows under the same key must not reuse an IV.
#[test]
fn each_encryption_gets_a_fresh_iv() {
    let key = cfb8_key();
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..64 {
        let (iv, _) = key.create_encryptor(&mut os_rng()).unwrap();
        assert!(seen.insert(iv), "IV repeated across encryptions: {iv:02x?}");
    }
}

/// Identical plaintext under the same key must give different ciphertext, because the IV differs.
#[test]
fn identical_plaintext_gives_different_ciphertext() {
    let key = cfb8_key();
    let plaintext = [0x77u8; 2 * TOY_LEN];

    let mut first = plaintext;
    key.encrypt_inplace(&mut os_rng(), &mut first).unwrap();
    let mut second = plaintext;
    key.encrypt_inplace(&mut os_rng(), &mut second).unwrap();
    assert_ne!(first, second);

    // ...and, within one message, a run of identical plaintext bytes must not give a run of
    // identical ciphertext bytes: the register changes on every byte. Compared a block at a time
    // rather than byte against byte, because two single bytes coincide once in 256 runs by chance
    // while two 16-byte halves do so once in 2^128.
    assert_ne!(
        first[..TOY_LEN],
        first[TOY_LEN..],
        "the shifting register should break the pattern within a message"
    );
}

// ---- key handling ------------------------------------------------------------------------

/// The key's construction suite: the type, binding and strength policy of `from_key_material`.
#[test]
fn the_key_enforces_the_material_policy() {
    TestFrameworkFromKeyMaterial::new()
        .test::<TOY_LEN, ToyCfb8Key>(Toy::CFB8_ALG_NAME, SecurityStrength::_128bit);
}

// ---- every length, no padding ------------------------------------------------------------

/// CFB8 is a stream cipher with a one-byte segment: every length round-trips, the ciphertext is
/// exactly as long as the plaintext, and no padding layer is involved.
#[test]
fn every_length_round_trips_without_padding() {
    let key = cfb8_key();
    for len in 0..=(2 * TOY_LEN + 1) {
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
