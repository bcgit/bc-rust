//! The stream modes through the [`SymmetricCipherEncryptor`] / [`SymmetricCipherDecryptor`] API.
//!
//! The stream traits extend the symmetric-cipher traits with `FINAL_LEN = 0`: `CFBWorker` and `CFB8Worker`
//! implement both, the separate-output half over `bouncycastle_symmetric::stream`'s helpers, and
//! `CTRWorker` and `OFBWorker` get both from `StreamCipher` over their keystreams. That is what lets a caller
//! hold any of the six modes through one trait: a padded `CBCWorker` or `ECBWorker` with the padded block as
//! its final output, and a stream mode with nothing.
//!
//! What is worth testing here is the bridge, not the ciphers, which their own suites cover:
//!
//! * that the modes really do satisfy the shared conformance suite for those traits, the same one
//!   the padding adapters run;
//! * that the separate-output API agrees byte for byte with the in-place one, since it is written
//!   in terms of it;
//! * that it leaves the caller's input alone, which is the one thing the in-place API cannot offer
//!   and therefore the reason to have both;
//! * and that the length predictions are exact, not upper bounds.

use super::common;

use bouncycastle_core::hazmat::Mode;
use bouncycastle_core::symmetric_key::{
    FromKeyMaterial, SymmetricDecryptionKey, SymmetricEncryptionKey,
};
use bouncycastle_core::traits::{
    StreamCipherDecryptor, StreamCipherEncryptor, SymmetricCipherDecryptor,
    SymmetricCipherEncryptor,
};
use bouncycastle_core_test_framework::symmetric_ciphers::TestFrameworkSymmetricCipher;
use bouncycastle_core_test_framework::symmetric_ciphers::{AsIV, AsNonce};
use bouncycastle_symmetric::BlockCipherKey;
use bouncycastle_symmetric::modes::{CFB, CFB8, CTR, CTRWorker, OFB};
use bouncycastle_symmetric::{Decrypting, Encrypting};
use common::os_rng;
use common::{TOY_LEN, Toy, toy_key};

type ToyCtr<'k, Dir> = CTRWorker<'k, Toy, Dir, TOY_LEN, 12>;

/// The toy key under the stream mode `M`.
fn key_for<M: Mode<Toy>>() -> BlockCipherKey<Toy, M> {
    BlockCipherKey::from_key_material(&toy_key()).expect("the toy key")
}

/// All four stream modes must satisfy the shared conformance suite for the symmetric-cipher
/// traits -- the same suite the padded adapters run, with `required_alignment` left at 1 because a
/// stream cipher accepts every length.
///
/// It pins the whole contract: one-shot round trips at every length, the `alloc` one-shots against
/// the `_out` ones, streaming in eight chunkings with `update_out_len` exact on every call,
/// `do_encrypt_final_out` / `do_decrypt_final_out` against `do_encrypt_final` / `do_decrypt_final`,
/// a driven RNG reproducing its init data, corruption detection, short output buffers refused with
/// the required length, and the key-type and security-strength policy.
#[test]
fn the_stream_modes_conform_to_the_symmetric_cipher_suite() {
    let framework = TestFrameworkSymmetricCipher::new();
    framework.test_key::<TOY_LEN, TOY_LEN, 0, _, AsIV>(&key_for::<CFB>(), &mut os_rng());
    framework.test_key::<TOY_LEN, TOY_LEN, 0, _, AsIV>(&key_for::<CFB8>(), &mut os_rng());
    framework.test_key::<TOY_LEN, TOY_LEN, 0, _, AsNonce>(&key_for::<OFB>(), &mut os_rng());
    framework.test_key::<TOY_LEN, 12, 0, _, AsNonce>(&key_for::<CTR<12>>(), &mut os_rng());
}

/// The separate-output API must produce exactly what the in-place API produces, for the same key
/// and init data. The separate-output API is written in terms of `do_encrypt_inplace`, so this is
/// the check that the bridge adds nothing and loses nothing.
#[test]
fn the_two_apis_agree_byte_for_byte() {
    fn check<'k, K, const KEY_LEN: usize, const INIT_DATA_LEN: usize>(name: &str, key: &'k K)
    where
        K: SymmetricEncryptionKey<KEY_LEN, INIT_DATA_LEN, 0>
            + SymmetricDecryptionKey<KEY_LEN, INIT_DATA_LEN, 0>,
        K::Encryptor<'k>: StreamCipherEncryptor<INIT_DATA_LEN>,
        K::Decryptor<'k>: StreamCipherDecryptor<INIT_DATA_LEN>,
    {
        for len in [0usize, 1, 15, 16, 17, 63, 64, 171] {
            let plaintext: Vec<u8> = (0..len).map(|i| (i * 7 + 1) as u8).collect();

            // The in-place API, which the mode implements directly.
            let (init, mut enc) = key.create_encryptor(&mut os_rng()).unwrap();
            let mut in_place = plaintext.clone();
            enc.do_encrypt_inplace(&mut in_place).unwrap();

            // The separate-output API, under the same init data.
            let mut dec_as_sym = key.create_decryptor(&init);
            let mut out = vec![0u8; plaintext.len()];
            let n = dec_as_sym.do_decrypt_out(&in_place, &mut out).unwrap();
            let last = dec_as_sym.do_decrypt_final().unwrap();
            assert_eq!(n, plaintext.len(), "{name}, len {len}: everything is released immediately");
            assert_eq!(last.len(), 0, "{name}: a stream cipher has no final output");
            assert_eq!(out, plaintext, "{name}, len {len}: the two APIs must agree");
        }
    }

    check::<_, TOY_LEN, TOY_LEN>("CFBWorker", &key_for::<CFB>());
    check::<_, TOY_LEN, TOY_LEN>("CFB8Worker", &key_for::<CFB8>());
    check::<_, TOY_LEN, TOY_LEN>("OFBWorker", &key_for::<OFB>());
    check::<_, TOY_LEN, 12>("CTRWorker", &key_for::<CTR<12>>());
}

/// The separate-output API must leave the caller's input untouched. That is the whole reason a
/// stream cipher wants it as well as the in-place one, so it is worth asserting rather than
/// assuming.
#[test]
fn the_input_buffer_is_not_modified() {
    let plaintext: Vec<u8> = (0..100u8).collect();
    let original = plaintext.clone();

    let key = key_for::<CFB>();

    let (_init, mut enc) = key.create_encryptor(&mut os_rng()).unwrap();
    let mut ciphertext = vec![0u8; plaintext.len()];
    enc.do_encrypt_out(&plaintext, &mut ciphertext).unwrap();

    assert_eq!(plaintext, original, "the plaintext must be left alone");
    assert_ne!(ciphertext, original, "...and the ciphertext must actually be encrypted");
}

/// The length predictions are exact for a stream cipher, not upper bounds: what goes in comes out.
#[test]
fn the_length_predictions_are_exact() {
    let key = key_for::<CTR<12>>();
    for len in [0usize, 1, 15, 16, 17, 1000] {
        assert_eq!(
            <ToyCtr<Encrypting> as SymmetricCipherEncryptor<12, 0>>::encrypt_out_len(len),
            len,
            "encrypt_out_len is the identity"
        );
        assert_eq!(
            <ToyCtr<Decrypting> as SymmetricCipherDecryptor<12, 0>>::decrypt_out_len(len),
            len,
            "decrypt_out_len is exact, not an upper bound"
        );

        let (_, enc) = key.create_encryptor(&mut os_rng()).unwrap();
        assert_eq!(enc.do_encrypt_out_len(len), len, "update_out_len is the identity");
    }
}

/// A short output buffer is refused with the length it needed, and nothing is consumed -- so the
/// same call with a big enough buffer then succeeds and gives the answer it would have given.
#[test]
fn a_short_output_buffer_is_refused_without_consuming_anything() {
    use bouncycastle_core::errors::SymmetricCipherError;

    let key = key_for::<CFB>();
    let plaintext: Vec<u8> = (0..32u8).collect();

    let (init, mut enc) = key.create_encryptor(&mut os_rng()).unwrap();

    let mut too_small = vec![0u8; plaintext.len() - 1];
    match enc.do_encrypt_out(&plaintext, &mut too_small) {
        Err(SymmetricCipherError::OutputBufferTooSmall(needed)) => {
            assert_eq!(needed, plaintext.len(), "the error carries the required length");
        }
        other => panic!("expected OutputBufferTooSmall, got {other:?}"),
    }

    // Nothing was consumed, so the keystream has not advanced: the retry must give exactly what a
    // fresh encryptor under the same init data would.
    let mut big_enough = vec![0u8; plaintext.len()];
    enc.do_encrypt_out(&plaintext, &mut big_enough).unwrap();

    let (_, mut fresh) =
        key.create_encryptor(&mut bouncycastle_core::hazmat::FixedSeedRNG::new(init)).unwrap();
    let mut reference = plaintext.clone();
    fresh.do_encrypt_inplace(&mut reference).unwrap();
    assert_eq!(big_enough, reference, "the refused call must not have advanced the keystream");
}

/// The decrypt side refuses a short output buffer too, with the length it needed.
///
/// The mirror of the encryptor test above. Worth having separately rather than assuming symmetry:
/// the two directions are separate impls with their own buffer check, and mutation testing showed the
/// decryptor's comparison was unexercised until this existed.
#[test]
fn a_short_output_buffer_is_refused_when_decrypting_too() {
    use bouncycastle_core::errors::SymmetricCipherError;

    let key = key_for::<CFB>();
    let plaintext: Vec<u8> = (0..32u8).collect();

    // Encrypt normally, then try to decrypt into a buffer one byte too small.
    let (init, mut enc) = key.create_encryptor(&mut os_rng()).unwrap();
    let mut ciphertext = plaintext.clone();
    enc.do_encrypt_inplace(&mut ciphertext).unwrap();

    let mut dec = key.create_decryptor(&init);

    let mut too_small = vec![0u8; ciphertext.len() - 1];
    match dec.do_decrypt_out(&ciphertext, &mut too_small) {
        Err(SymmetricCipherError::OutputBufferTooSmall(needed)) => {
            assert_eq!(needed, ciphertext.len(), "the error carries the required length");
        }
        other => panic!("expected OutputBufferTooSmall, got {other:?}"),
    }

    // Nothing was consumed, so the retry recovers the plaintext exactly.
    let mut big_enough = vec![0u8; ciphertext.len()];
    let n = dec.do_decrypt_out(&ciphertext, &mut big_enough).unwrap();
    assert_eq!(n, ciphertext.len());
    assert_eq!(big_enough, plaintext, "the refused call must not have advanced the keystream");

    // An oversized buffer is fine, the data lands in the leading bytes and the rest is zeroed: the
    // check is "too short", not "not exactly equal".
    let mut oversized = vec![0xAAu8; ciphertext.len() + 8];
    let mut dec = key.create_decryptor(&init);
    let n = dec.do_decrypt_out(&ciphertext, &mut oversized).expect("an oversized buffer is fine");
    assert_eq!(n, ciphertext.len());
    assert_eq!(&oversized[..n], &plaintext[..], "the data lands in the leading bytes");
    assert!(oversized[n..].iter().all(|&b| b == 0), "the rest is zeroed");
}

/// The allocating one-shots -- the `Vec`-returning `encrypt` / `decrypt`, which no other test here
/// reaches -- round-trip at a length that is not a whole number of blocks, for all four stream
/// modes: the shape a caller most often wants from this API.
#[test]
fn the_allocating_one_shots_round_trip() {
    let message = b"a message of no particular length at all";

    // CFB128
    let key = key_for::<CFB>();
    let (iv, ct) = key.encrypt(&mut os_rng(), message).unwrap();
    assert_eq!(ct.len(), message.len(), "a stream cipher does not change the length");
    assert_eq!(key.decrypt(&iv, &ct).unwrap(), message);

    // CFB8
    let key = key_for::<CFB8>();
    let (iv, ct) = key.encrypt(&mut os_rng(), message).unwrap();
    assert_eq!(key.decrypt(&iv, &ct).unwrap(), message);

    // OFB
    let key = key_for::<OFB>();
    let (iv, ct) = key.encrypt(&mut os_rng(), message).unwrap();
    assert_eq!(ct.len(), message.len(), "a stream cipher does not change the length");
    assert_eq!(key.decrypt(&iv, &ct).unwrap(), message);

    // CTR
    let key = key_for::<CTR<12>>();
    let (nonce, ct) = key.encrypt(&mut os_rng(), message).unwrap();
    assert_eq!(nonce.len(), 12, "CTR's init data is its 12-byte nonce");
    assert_eq!(key.decrypt(&nonce, &ct).unwrap(), message);
}
