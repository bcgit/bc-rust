//! What the `module_gate_fips_*` binaries share: every service of this crate that has no
//! self-test of its own, made once ([`make_every_service`], [`make_workers`]), and the two
//! assertions about them in the FIPS 140-3 error state: none is made
//! ([`assert_no_service_is_made`]), and what was made before it has stopped
//! ([`assert_every_made_service_has_stopped`], [`assert_every_worker_has_stopped`]).
//!
//! The services: SM4, ARIA, Camellia and two-key TDEA, as raw permutations and as keys of a mode;
//! a key of a mode, and of XTS, over a permutation from outside the crate (`Toy`);
//! ChaCha20, Poly1305 and ChaCha20-Poly1305; the SP 800-108 KDFs; and TSS1.
//!
//! And the module's modes over a cipher from outside the crate
//! ([`assert_modes_over_a_foreign_cipher_stop`]): its keys and workers made before a failure, the
//! hazmat `Mode` traits called directly, and a stream cipher over a foreign keystream.
#![allow(dead_code)]

#[path = "../modes/common/mod.rs"]
mod toy;

use bouncycastle_core::errors::{KDFError, KeyMaterialError, SymmetricCipherError};
use bouncycastle_core::fips::SelfTestStatus;
use bouncycastle_core::hazmat::{BlockPermutation, KeyExpansion, KeyStream};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::symmetric_key::{
    AEADDecryptionKey, AEADEncryptionKey, AEADInPlaceDecryptionKey, AEADInPlaceEncryptionKey,
    FromKeyMaterial, MACGenerationKey, MACVerificationKey, SymmetricDecryptionKey,
    SymmetricEncryptionKey, SymmetricNonceEncryptionKey,
};
use bouncycastle_core::traits::{
    AEADCipherDecryptor, AEADCipherEncryptor, KDF, MACGenerator, MACVerifier, SeekableStreamCipher,
    StreamCipherEncryptor, SymmetricCipherDecryptor, SymmetricCipherEncryptor,
};
use bouncycastle_core_test_framework::FailingRNG;
use bouncycastle_symmetric::aria::hazmat::{ARIA128Internal, ARIA192Internal, ARIA256Internal};
use bouncycastle_symmetric::aria::{ARIA128Key, ARIA256Key};
use bouncycastle_symmetric::camellia::hazmat::{
    Camellia128Internal, Camellia192Internal, Camellia256Internal,
};
use bouncycastle_symmetric::camellia::{Camellia_CTR_192, Camellia128Key, Camellia192Key};
use bouncycastle_symmetric::chacha20::hazmat::{ChaCha20KeyStream, keystream_at};
use bouncycastle_symmetric::chacha20::{ChaCha20, ChaCha20Key};
use bouncycastle_symmetric::chacha20_poly1305_aead::{ChaCha20_Poly1305, ChaCha20Poly1305Key};
use bouncycastle_symmetric::kbkdf::{
    KDF_Counter_CMAC_AES128, KDF_Counter_HMAC_SHA256, KDF_DoublePipeline_HMAC_SHA256,
    KDF_Feedback_HMAC_SHA256, KDF_KMAC128,
};
use bouncycastle_symmetric::modes::hazmat::xts::XTSPermutation;
use bouncycastle_symmetric::modes::{
    CBC, CMAC, CTR, CTR_NONCE_LEN, GCM, GCM_NONCE_LEN, GMAC, XTSKey,
};
use bouncycastle_symmetric::padding::NoPadding;
use bouncycastle_symmetric::poly1305::hazmat::key_from_bytes;
use bouncycastle_symmetric::poly1305::{Poly1305, Poly1305Key};
use bouncycastle_symmetric::sm4::hazmat::SM4Internal;
use bouncycastle_symmetric::sm4::{SM4_CTR, SM4Key};
use bouncycastle_symmetric::tdes::TDES2Key;
use bouncycastle_symmetric::tdes::hazmat::TDES2Internal;
use bouncycastle_symmetric::tss1::{TSS1_011B, TSS1Error};
use bouncycastle_symmetric::{BlockCipherKey, Decrypting, Encrypting};
use core::num::NonZeroU8;
use std::panic::{AssertUnwindSafe, catch_unwind};
use toy::{TOY_LEN, Toy};

// An XTS key is made over AES alone; the toy carries its marker so that the key of XTS over a
// permutation from outside the crate can be made here.
impl XTSPermutation for Toy {}

const FAILED: SymmetricCipherError =
    SymmetricCipherError::SelfTestNotPassed(SelfTestStatus::Failed);

/// Runs `f`, which must panic, and returns its panic message.
pub fn panic_message<R>(f: impl FnOnce() -> R) -> String {
    let payload = catch_unwind(AssertUnwindSafe(f)).err().expect("the call must panic");
    payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
        .unwrap_or_default()
}

/// The panic of a step of `service` in the error state `AES` entered, which is the failure every
/// binary here injects.
fn stopped(service: &str) -> String {
    format!(
        "{service} cannot be used: the module is in the FIPS 140-3 error state since the AES \
         self-test failed"
    )
}

/// `N` distinct bytes as a key of `key_type`, at the strength of its length.
fn material<const N: usize>(key_type: KeyType) -> KeyMaterial<N> {
    let bytes: [u8; N] = core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(1));
    KeyMaterial::from_bytes_as_type(&bytes, key_type).unwrap()
}

fn cipher<const N: usize>() -> KeyMaterial<N> {
    material(KeyType::SymmetricCipherKey)
}

/// A two-key TDEA bundle: NIST CAVP TCBCMMT2.rsp, [DECRYPT] COUNT = 0.
fn two_key() -> KeyMaterial<16> {
    KeyMaterial::from_bytes_as_type(
        &[
            0xbc, 0xfe, 0x7f, 0x25, 0xf2, 0xb0, 0xa7, 0x2c, //
            0x62, 0x76, 0xae, 0x1f, 0x38, 0x9d, 0x8a, 0xe9,
        ],
        KeyType::SymmetricCipherKey,
    )
    .unwrap()
}

/// A key-derivation key.
fn kdk<const N: usize>() -> KeyMaterial<N> {
    material(KeyType::CryptographicRandom)
}

fn threshold() -> NonZeroU8 {
    NonZeroU8::new(1).unwrap()
}

/// Every key and raw permutation with no self-test, made once.
pub struct Made {
    sm4: SM4Internal,
    aria128: ARIA128Internal,
    aria192: ARIA192Internal,
    aria256: ARIA256Internal,
    camellia128: Camellia128Internal,
    camellia192: Camellia192Internal,
    camellia256: Camellia256Internal,
    tdes2: TDES2Internal,
    sm4_ctr: SM4Key<CTR>,
    aria_gcm: ARIA256Key<GCM>,
    aria_cbc: ARIA128Key<CBC<NoPadding>>,
    camellia_cmac: Camellia128Key<CMAC>,
    camellia_ctr: Camellia192Key<CTR>,
    tdes2_cbc: TDES2Key<CBC<NoPadding>>,
    toy_cbc: BlockCipherKey<Toy, CBC<NoPadding>>,
    chacha: ChaCha20Key,
    aead: ChaCha20Poly1305Key,
}

/// Makes every service once. Each must be made: this runs before any failure, and in the
/// additive binary, where no self-test has run and none is needed.
pub fn make_every_service() -> Made {
    let mac = material::<16>(KeyType::MACKey);
    Made {
        sm4: <SM4Internal as KeyExpansion<16>>::new(&cipher()).unwrap(),
        aria128: <ARIA128Internal as KeyExpansion<16>>::new(&cipher()).unwrap(),
        aria192: <ARIA192Internal as KeyExpansion<24>>::new(&cipher()).unwrap(),
        aria256: <ARIA256Internal as KeyExpansion<32>>::new_allow_weak(&cipher()).unwrap(),
        camellia128: <Camellia128Internal as KeyExpansion<16>>::new(&cipher()).unwrap(),
        camellia192: <Camellia192Internal as KeyExpansion<24>>::new_allow_weak(&cipher()).unwrap(),
        camellia256: <Camellia256Internal as KeyExpansion<32>>::new(&cipher()).unwrap(),
        tdes2: <TDES2Internal as KeyExpansion<16>>::new(&two_key()).unwrap(),
        sm4_ctr: SM4Key::from_key_material(&cipher()).unwrap(),
        aria_gcm: ARIA256Key::from_key_material(&cipher()).unwrap(),
        aria_cbc: ARIA128Key::from_key_material_allow_weak(&cipher()).unwrap(),
        camellia_cmac: Camellia128Key::from_key_material(&mac).unwrap(),
        camellia_ctr: Camellia192Key::from_key_material(&cipher()).unwrap(),
        tdes2_cbc: TDES2Key::from_key_material(&two_key()).unwrap(),
        toy_cbc: BlockCipherKey::from_key_material(&cipher::<TOY_LEN>()).unwrap(),
        chacha: ChaCha20Key::from_key_material(&cipher()).unwrap(),
        aead: ChaCha20Poly1305Key::from_key_material(&cipher()).unwrap(),
    }
}

/// Workers of the made keys, each part way through a message, and the workers with no key.
pub struct Workers<'k> {
    /// Three bytes into a keystream block, so that its next short call needs no new block.
    sm4_ctr: SM4_CTR<'k, Encrypting>,
    camellia_ctr: Camellia_CTR_192<'k, Encrypting>,
    /// Three bytes into a keystream block, as the CTR workers are.
    chacha: ChaCha20<'k, Encrypting>,
    /// At block 5 of a nonce, with nothing buffered.
    keystream: ChaCha20KeyStream<'k>,
    poly_update: Poly1305<Encrypting>,
    poly_final: Poly1305<Encrypting>,
    poly_verify: Poly1305<Decrypting>,
    aead_aad: ChaCha20_Poly1305<'k, Encrypting>,
    aead_data: ChaCha20_Poly1305<'k, Encrypting>,
    aead_final: ChaCha20_Poly1305<'k, Encrypting>,
    aead_decrypt: ChaCha20_Poly1305<'k, Decrypting>,
    aead_decrypt_final: ChaCha20_Poly1305<'k, Decrypting>,
    aead_decrypt_short: ChaCha20_Poly1305<'k, Decrypting>,
    /// With nothing left to do but finish, which a stream cipher does with no block call.
    chacha_final: ChaCha20<'k, Encrypting>,
    chacha_dec_final: ChaCha20<'k, Decrypting>,
    /// Keys no worker has been made from.
    poly_keys: [Poly1305Key; 2],
}

/// Makes the workers, and puts each through a first step.
pub fn make_workers(made: &Made) -> Workers<'_> {
    let mut sm4_ctr = made.sm4_ctr.create_encryptor_nonce(&[1; CTR_NONCE_LEN]);
    assert_eq!(sm4_ctr.do_encrypt_inplace(&mut [0u8; 3]), Ok(3));
    let mut camellia_ctr = made.camellia_ctr.create_encryptor_nonce(&[1; CTR_NONCE_LEN]);
    assert_eq!(camellia_ctr.do_encrypt_inplace(&mut [0u8; 3]), Ok(3));
    let mut chacha = made.chacha.create_encryptor_nonce(&[1; 12]);
    assert_eq!(chacha.do_encrypt_inplace(&mut [0u8; 3]), Ok(3));
    let mut poly_final = key_from_bytes(&[2; 32]).into_generator();
    poly_final.do_update(b"a message");
    let mut aead_data = made.aead.create_encryptor_nonce(&[3; 12]);
    aead_data.do_update_aad(b"ad").unwrap();
    Workers {
        sm4_ctr,
        camellia_ctr,
        chacha,
        keystream: keystream_at(&made.chacha, &[2; 12], 5),
        poly_update: key_from_bytes(&[1; 32]).into_generator(),
        poly_final,
        poly_verify: key_from_bytes(&[3; 32]).into_verifier(),
        aead_aad: made.aead.create_encryptor_nonce(&[2; 12]),
        aead_data,
        aead_final: made.aead.create_encryptor_nonce(&[4; 12]),
        aead_decrypt: made.aead.create_decryptor(&[5; 12]),
        aead_decrypt_final: made.aead.create_decryptor(&[6; 12]),
        aead_decrypt_short: made.aead.create_decryptor(&[7; 12]),
        chacha_final: made.chacha.create_encryptor_nonce(&[8; 12]),
        chacha_dec_final: made.chacha.create_decryptor(&[8; 12]),
        poly_keys: [key_from_bytes(&[4; 32]), key_from_bytes(&[5; 32])],
    }
}

/// The KDFs and TSS1 make no object that holds state: each derives, and splits and recombines,
/// here. Runs before any failure, and in the additive binary.
pub fn assert_every_stateless_service_runs() {
    let mut out = KeyMaterial::<64>::new();
    assert_eq!(
        KDF_Counter_HMAC_SHA256::new().derive_key_out(&kdk::<32>(), b"f", 32, &mut out),
        Ok(32)
    );
    assert_eq!(
        KDF_Counter_CMAC_AES128::new().derive_key_out(&kdk::<16>(), b"f", 32, &mut out),
        Ok(32)
    );
    assert_eq!(
        KDF_Feedback_HMAC_SHA256::new(b"iv").derive_key_out(&kdk::<32>(), b"f", 32, &mut out),
        Ok(32)
    );
    assert_eq!(
        KDF_DoublePipeline_HMAC_SHA256::new().derive_key_out(&kdk::<32>(), b"f", 32, &mut out),
        Ok(32)
    );
    assert_eq!(KDF_KMAC128::new(b"label").derive_key_out(&kdk::<32>(), b"c", 32, &mut out), Ok(32));

    // A threshold of 1 draws nothing from the RNG, so a fixed one will do.
    let mut rng = bouncycastle_core::hazmat::FixedSeedRNG::new([0u8; 8]);
    let (mut a, mut b) = ([0xFFu8; 4], [0xFFu8; 4]);
    assert_eq!(TSS1_011B::split_out(b"key", threshold(), &mut rng, &mut [&mut a, &mut b]), Ok(4));
    let mut secret = [0xFFu8; 3];
    assert_eq!(TSS1_011B::recombine_out(&[&a], threshold(), &mut secret), Ok(3));
    assert_eq!(&secret, b"key");
    #[cfg(feature = "alloc")]
    {
        let n = NonZeroU8::new(2).unwrap();
        let shares = TSS1_011B::split(b"key", threshold(), n, &mut rng).unwrap();
        assert_eq!(&*TSS1_011B::recombine(&[&shares[1]], threshold()).unwrap(), b"key");
    }
}

/// `new` and `new_allow_weak` of the raw permutation `P` both refuse, for a good key and, the
/// gate being ahead of every check of the key, for a seed that is no cipher key at all.
fn assert_no_permutation<
    P: KeyExpansion<N> + BlockPermutation<B>,
    const N: usize,
    const B: usize,
>(
    good: &KeyMaterial<N>,
) {
    let seed = material::<N>(KeyType::Seed);
    for key in [good, &seed] {
        assert_eq!(P::new(key).err(), Some(FAILED));
        assert_eq!(P::new_allow_weak(key).err(), Some(FAILED));
    }
}

/// Both constructors of the key `K` refuse, for a good key and for one of the wrong type, and
/// so does `generate`.
fn assert_no_key<K: FromKeyMaterial<N>, const N: usize>(good: &KeyMaterial<N>) {
    let seed = material::<N>(KeyType::Seed);
    for key in [good, &seed] {
        assert_eq!(K::from_key_material(key).err(), Some(FAILED));
        assert_eq!(K::from_key_material_allow_weak(key).err(), Some(FAILED));
    }
    // Nor is one drawn: the gate answers before the RNG is asked.
    assert_eq!(K::generate(&mut FailingRNG).err(), Some(FAILED));
}

/// In the error state no service with no self-test is made: every constructor that returns a
/// `Result` returns `SelfTestNotPassed(Failed)` through it, before any check of its arguments,
/// the one that returns none panics, and a derivation, a split and a recombination give out
/// nothing.
pub fn assert_no_service_is_made() {
    assert_no_permutation::<SM4Internal, 16, 16>(&cipher());
    assert_no_permutation::<ARIA128Internal, 16, 16>(&cipher());
    assert_no_permutation::<ARIA192Internal, 24, 16>(&cipher());
    assert_no_permutation::<ARIA256Internal, 32, 16>(&cipher());
    assert_no_permutation::<Camellia128Internal, 16, 16>(&cipher());
    assert_no_permutation::<Camellia192Internal, 24, 16>(&cipher());
    assert_no_permutation::<Camellia256Internal, 32, 16>(&cipher());
    assert_no_permutation::<TDES2Internal, 16, 8>(&two_key());

    assert_no_key::<SM4Key<CTR>, 16>(&cipher());
    assert_no_key::<ARIA256Key<GCM>, 32>(&cipher());
    assert_no_key::<Camellia128Key<CMAC>, 16>(&material(KeyType::MACKey));
    assert_no_key::<TDES2Key<CBC<NoPadding>>, 16>(&two_key());
    // A mode's key over a permutation that is not this crate's, and has no gate of its own.
    assert_no_key::<BlockCipherKey<Toy, CBC<NoPadding>>, TOY_LEN>(&cipher());
    assert_no_key::<BlockCipherKey<Toy, CMAC>, TOY_LEN>(&material(KeyType::MACKey));
    assert_no_key::<XTSKey<Toy>, 32>(&cipher());
    assert_no_key::<ChaCha20Key, 32>(&cipher());
    assert_no_key::<ChaCha20Poly1305Key, 32>(&cipher());

    // Poly1305's key constructor returns no `Result`. What follows the name is the cause, which
    // differs between the binaries.
    let message = panic_message(|| key_from_bytes(&[1; 32]));
    assert!(message.starts_with("Poly1305 cannot be used: "), "{message}");

    // The KDFs: the gate is ahead of the request's checks (a length of zero is refused by
    // every one of them), and the output is zeroized.
    let refused = Err(KDFError::SelfTestNotPassed(SelfTestStatus::Failed));
    for len in [32, 0] {
        let mut out = material::<64>(KeyType::CryptographicRandom);
        assert_eq!(
            KDF_Counter_HMAC_SHA256::new().derive_key_out(&kdk::<32>(), b"f", len, &mut out),
            refused
        );
        assert_eq!(out.key_len(), 0);
        let mut out = material::<64>(KeyType::CryptographicRandom);
        assert_eq!(
            KDF_Counter_CMAC_AES128::new().derive_key_out(&kdk::<16>(), b"f", len, &mut out),
            refused
        );
        assert_eq!(out.key_len(), 0);
        let mut out = material::<64>(KeyType::CryptographicRandom);
        assert_eq!(
            KDF_Feedback_HMAC_SHA256::new(b"iv").derive_key_out(&kdk::<32>(), b"f", len, &mut out),
            refused
        );
        assert_eq!(out.key_len(), 0);
        let mut out = material::<64>(KeyType::CryptographicRandom);
        assert_eq!(
            KDF_DoublePipeline_HMAC_SHA256::new().derive_key_out(&kdk::<32>(), b"f", len, &mut out),
            refused
        );
        assert_eq!(out.key_len(), 0);
        let mut out = material::<64>(KeyType::CryptographicRandom);
        assert_eq!(
            KDF_KMAC128::new(b"label").derive_key_out(&kdk::<32>(), b"c", len, &mut out),
            refused
        );
        assert_eq!(out.key_len(), 0);
    }

    // TSS1: ahead of its checks too (no buffer here is long enough for a share, and there are
    // no shares to recombine), with the buffers zeroized.
    let refused = || TSS1Error::SelfTestNotPassed(SelfTestStatus::Failed);
    let mut rng = bouncycastle_core::hazmat::FixedSeedRNG::new([0u8; 8]);
    let (mut a, mut b) = ([0xFFu8; 4], [0xFFu8; 4]);
    assert_eq!(
        TSS1_011B::split_out(b"key", threshold(), &mut rng, &mut [&mut a, &mut b]),
        Err(refused())
    );
    assert_eq!((a, b), ([0u8; 4], [0u8; 4]));
    let mut short = [0xFFu8; 1];
    assert_eq!(
        TSS1_011B::split_out(b"key", threshold(), &mut rng, &mut [&mut short]),
        Err(refused())
    );
    let share = [1u8, b'k', b'e', b'y'];
    let mut secret = [0xFFu8; 3];
    assert_eq!(TSS1_011B::recombine_out(&[&share], threshold(), &mut secret), Err(refused()));
    assert_eq!(secret, [0u8; 3]);
    assert_eq!(TSS1_011B::recombine_out(&[], threshold(), &mut secret), Err(refused()));
    #[cfg(feature = "alloc")]
    {
        let n = NonZeroU8::new(2).unwrap();
        assert_eq!(TSS1_011B::split(b"key", threshold(), n, &mut rng).err(), Some(refused()));
        // Fewer shares than the threshold: the gate is ahead of that check too.
        let three = NonZeroU8::new(3).unwrap();
        assert_eq!(TSS1_011B::split(b"key", three, n, &mut rng).err(), Some(refused()));
        assert_eq!(TSS1_011B::recombine(&[&share], threshold()).err(), Some(refused()));
        assert_eq!(TSS1_011B::recombine(&[], threshold()).err(), Some(refused()));
    }
}

/// Every block method of the permutation `perm`, and its `assert_operational`, panics naming
/// `name`.
fn assert_permutation_has_stopped<P: BlockPermutation<B>, const B: usize>(perm: &P, name: &str) {
    let expected = stopped(name);
    assert_eq!(panic_message(|| perm.encrypt_block(&mut [0u8; B])), expected);
    assert_eq!(panic_message(|| perm.decrypt_block(&mut [0u8; B])), expected);
    assert_eq!(panic_message(|| perm.encrypt_2blocks(&mut [[0u8; B]; 2])), expected);
    assert_eq!(panic_message(|| perm.decrypt_2blocks(&mut [[0u8; B]; 2])), expected);
    assert_eq!(panic_message(|| perm.encrypt_4blocks(&mut [[0u8; B]; 4])), expected);
    assert_eq!(panic_message(|| perm.decrypt_4blocks(&mut [[0u8; B]; 4])), expected);
    assert_eq!(panic_message(|| perm.assert_operational()), expected);
}

/// In the error state the keys and permutations made before it take in and give out nothing
/// more: each panics, naming itself and the failure.
pub fn assert_every_made_service_has_stopped(made: &Made) {
    assert_permutation_has_stopped(&made.sm4, "SM4");
    assert_permutation_has_stopped(&made.aria128, "ARIA-128");
    assert_permutation_has_stopped(&made.aria192, "ARIA-192");
    assert_permutation_has_stopped(&made.aria256, "ARIA-256");
    assert_permutation_has_stopped(&made.camellia128, "Camellia-128");
    assert_permutation_has_stopped(&made.camellia192, "Camellia-192");
    assert_permutation_has_stopped(&made.camellia256, "Camellia-256");
    assert_permutation_has_stopped(&made.tdes2, "TDES-2KEY");
    // The four-block methods the lane engines have in their own right, besides the trait's.
    let mut four = [[0u8; 16]; 4];
    assert_eq!(
        panic_message(|| SM4Internal::encrypt_4blocks(&made.sm4, &mut four)),
        stopped("SM4")
    );
    assert_eq!(
        panic_message(|| SM4Internal::decrypt_4blocks(&made.sm4, &mut four)),
        stopped("SM4")
    );
    assert_eq!(
        panic_message(|| ARIA192Internal::encrypt_4blocks(&made.aria192, &mut four)),
        stopped("ARIA-192")
    );
    assert_eq!(
        panic_message(|| ARIA192Internal::decrypt_4blocks(&made.aria192, &mut four)),
        stopped("ARIA-192")
    );
    assert_eq!(
        panic_message(|| Camellia256Internal::encrypt_4blocks(&made.camellia256, &mut four)),
        stopped("Camellia-256")
    );
    assert_eq!(
        panic_message(|| Camellia256Internal::decrypt_4blocks(&made.camellia256, &mut four)),
        stopped("Camellia-256")
    );

    // The keys, through their modes.
    assert_eq!(
        panic_message(|| made
            .sm4_ctr
            .create_encryptor_nonce(&[9; CTR_NONCE_LEN])
            .do_encrypt_inplace(&mut [0u8; 20])),
        stopped("SM4")
    );
    assert_eq!(
        panic_message(|| made.aria_gcm.create_encryptor_nonce(&[9; GCM_NONCE_LEN])),
        stopped("ARIA-256")
    );
    assert_eq!(
        panic_message(|| made.aria_gcm.decrypt(&[9; GCM_NONCE_LEN], b"", &[0u8; 16])),
        stopped("ARIA-256")
    );
    assert_eq!(
        panic_message(|| made.aria_cbc.decrypt(&[0u8; 16], &[0u8; 16])),
        stopped("ARIA-128")
    );
    assert_eq!(panic_message(|| made.camellia_cmac.mac(b"m")), stopped("Camellia-128"));
    assert_eq!(
        panic_message(|| made.camellia_cmac.verify(b"m", &[0u8; 16])),
        stopped("Camellia-128")
    );
    assert_eq!(
        panic_message(|| made.tdes2_cbc.decrypt(&[0u8; 8], &[0u8; 8])),
        stopped("TDES-2KEY")
    );

    // ChaCha20: a new cipher's first block, in either direction.
    assert_eq!(
        panic_message(|| made
            .chacha
            .create_encryptor_nonce(&[9; 12])
            .do_encrypt_inplace(&mut [0u8; 1])),
        stopped("ChaCha20")
    );
    // ChaCha20-Poly1305: the one-time key is block 0 of the keystream, so no encryptor or
    // decryptor is made, and no one-shot runs.
    assert_eq!(panic_message(|| made.aead.create_encryptor_nonce(&[9; 12])), stopped("ChaCha20"));
    assert_eq!(panic_message(|| made.aead.create_decryptor(&[9; 12])), stopped("ChaCha20"));
    assert_eq!(
        panic_message(|| made.aead.encrypt_detached_inplace_nonce(&[9; 12], b"", &mut [0u8; 4])),
        stopped("ChaCha20")
    );
    assert_eq!(
        panic_message(|| made
            .aead
            .decrypt_detached_inplace(&[9; 12], b"", &mut [0u8; 4], &[0u8; 16])),
        stopped("ChaCha20")
    );
    // Nor is a nonce drawn for one: the RNG is not asked.
    assert_eq!(
        panic_message(|| made.chacha.create_encryptor(&mut FailingRNG)),
        stopped("ChaCha20")
    );
    assert_eq!(
        panic_message(|| made.chacha.encrypt_out(&mut FailingRNG, b"", &mut [])),
        stopped("ChaCha20")
    );
    assert_eq!(
        panic_message(|| made.aead.create_encryptor(&mut FailingRNG)),
        stopped("ChaCha20-Poly1305")
    );
    assert_eq!(
        panic_message(|| made.aead.encrypt_detached_inplace(&mut FailingRNG, b"", &mut [])),
        stopped("ChaCha20-Poly1305")
    );
    // Nor a keystream on its own.
    assert_eq!(panic_message(|| keystream_at(&made.chacha, &[9; 12], 5)), stopped("ChaCha20"));
    // Nor do the one-shots that copy, each in a wiped frame of its own.
    let nonce = [9u8; 12];
    let mut rng = bouncycastle_core::hazmat::FixedSeedRNG::new([0u8; 8]);
    assert_eq!(
        panic_message(|| made.aead.encrypt_out(&mut rng, b"", b"data", &mut [0u8; 20])),
        stopped("ChaCha20-Poly1305")
    );
    assert_eq!(
        panic_message(|| made.aead.encrypt_detached_out(&mut rng, b"", b"data", &mut [0u8; 4])),
        stopped("ChaCha20-Poly1305")
    );
    // The two that draw a nonce ask before the draw: the RNG is not asked.
    assert_eq!(
        panic_message(|| made.aead.encrypt_out(&mut FailingRNG, b"", b"", &mut [])),
        stopped("ChaCha20-Poly1305")
    );
    assert_eq!(
        panic_message(|| made.aead.encrypt_detached_out(&mut FailingRNG, b"", b"", &mut [])),
        stopped("ChaCha20-Poly1305")
    );
    assert_eq!(
        panic_message(|| made.aead.encrypt_nonce_out(&nonce, b"", b"data", &mut [0u8; 20])),
        stopped("ChaCha20")
    );
    assert_eq!(
        panic_message(|| made.aead.encrypt_detached_nonce_out(&nonce, b"", b"data", &mut [0u8; 4])),
        stopped("ChaCha20")
    );
    assert_eq!(
        panic_message(|| made.aead.decrypt_out(&nonce, b"", &[0u8; 20], &mut [0u8; 4])),
        stopped("ChaCha20")
    );
    assert_eq!(
        panic_message(|| made
            .aead
            .decrypt_detached_out(&nonce, b"", &[0u8; 4], &[0u8; 16], &mut [0u8; 4])),
        stopped("ChaCha20")
    );
}

/// In the error state the workers made before it stop at their next step, the ones that need no
/// new block or keystream for it included.
pub fn assert_every_worker_has_stopped(workers: Workers<'_>) {
    let Workers {
        mut sm4_ctr,
        mut camellia_ctr,
        mut chacha,
        mut keystream,
        mut poly_update,
        poly_final,
        poly_verify,
        mut aead_aad,
        mut aead_data,
        aead_final,
        mut aead_decrypt,
        aead_decrypt_final,
        aead_decrypt_short,
        chacha_final,
        chacha_dec_final,
        poly_keys: [poly_gen_key, poly_ver_key],
    } = workers;
    // Three bytes of keystream left from the block of the first call: no block call is made.
    assert_eq!(panic_message(|| sm4_ctr.do_encrypt_inplace(&mut [0u8; 3])), stopped("SM4"));
    assert_eq!(
        panic_message(|| camellia_ctr.do_encrypt_inplace(&mut [0u8; 3])),
        stopped("Camellia-192")
    );
    assert_eq!(panic_message(|| chacha.do_encrypt_inplace(&mut [0u8; 3])), stopped("ChaCha20"));
    // A call refused with an output buffer has written nothing of its input there.
    let mut out = [0xEEu8; 3];
    assert_eq!(panic_message(|| sm4_ctr.do_encrypt_out(b"abc", &mut out)), stopped("SM4"));
    assert_eq!(out, [0xEE; 3]);
    assert_eq!(panic_message(|| chacha.do_encrypt_out(b"abc", &mut out)), stopped("ChaCha20"));
    assert_eq!(out, [0xEE; 3]);
    // The keystream on its own: a new block, and the check a stream cipher makes of it.
    assert_eq!(panic_message(|| keystream.apply_blocks(&mut [[0u8; 64]])), stopped("ChaCha20"));
    assert_eq!(panic_message(|| keystream.apply_blocks(&mut [])), stopped("ChaCha20"));
    assert_eq!(panic_message(|| keystream.assert_operational()), stopped("ChaCha20"));

    // A seek past the end of the keystream, which would be refused with nothing computed, and
    // a final, which holds nothing back and so has nothing to give out.
    assert_eq!(panic_message(|| chacha.seek_to(u64::MAX)), stopped("ChaCha20"));
    assert_eq!(panic_message(|| sm4_ctr.do_encrypt_final()), stopped("SM4"));
    assert_eq!(panic_message(|| chacha_final.do_encrypt_final()), stopped("ChaCha20"));
    assert_eq!(panic_message(|| chacha_dec_final.do_decrypt_final()), stopped("ChaCha20"));

    // A Poly1305 key that exists moves into its worker, whose every step refuses.
    let mut late_generator = poly_gen_key.into_generator();
    assert_eq!(panic_message(|| late_generator.do_update(b"m")), stopped("Poly1305"));
    assert_eq!(panic_message(|| late_generator.do_final()), stopped("Poly1305"));
    let mut late_verifier = poly_ver_key.into_verifier();
    assert_eq!(panic_message(|| late_verifier.do_update(b"m")), stopped("Poly1305"));
    assert_eq!(panic_message(|| late_verifier.do_verify_final(&[0u8; 16])), stopped("Poly1305"));
    assert_eq!(panic_message(|| poly_update.do_update(b"m")), stopped("Poly1305"));
    assert_eq!(panic_message(|| poly_final.do_final()), stopped("Poly1305"));
    assert_eq!(panic_message(|| poly_verify.do_verify_final(&[0u8; 16])), stopped("Poly1305"));

    // Associated data, an empty call included, which reaches neither the MAC nor the cipher.
    assert_eq!(panic_message(|| aead_aad.do_update_aad(b"")), stopped("ChaCha20-Poly1305"));
    assert_eq!(panic_message(|| aead_aad.do_update_aad(b"ad")), stopped("ChaCha20-Poly1305"));
    // A data call asks before it writes to its output.
    let mut out = [0xEEu8; 20];
    assert_eq!(
        panic_message(|| aead_data.do_encrypt_out(b"abc", &mut out)),
        stopped("ChaCha20-Poly1305")
    );
    assert_eq!(out, [0xEE; 20]);
    assert_eq!(
        panic_message(|| aead_final.do_encrypt_final_detached_out(&mut [0u8; 16])),
        stopped("Poly1305")
    );
    // Four of the 20 bytes would be released, the rest held back as a possible tag.
    assert_eq!(
        panic_message(|| aead_decrypt.do_decrypt_out(&[0u8; 20], &mut out)),
        stopped("ChaCha20-Poly1305")
    );
    assert_eq!(out, [0xEE; 20]);
    assert_eq!(
        panic_message(
            || aead_decrypt_final.do_decrypt_final_detached_out(&[0u8; 16], &mut [0u8; 16])
        ),
        stopped("ChaCha20-Poly1305")
    );
    // No ciphertext was given, so there is no tag to check: the final still asks first.
    assert_eq!(
        panic_message(|| aead_decrypt_short.do_decrypt_final_out(&mut [0u8; 16])),
        stopped("ChaCha20-Poly1305")
    );
}

// ---------------------------------------------------------------------------------------------
// The module's modes over a cipher from outside it.
// ---------------------------------------------------------------------------------------------

/// A keystream from outside the crate, for `stream_cipher_over`. It has no
/// `assert_operational` of its own, so the provided body is what a stream cipher asks.
struct ToyKeyStream {
    next: u8,
}

impl bouncycastle_core::traits::Algorithm for ToyKeyStream {
    const ALG_NAME: &'static str = "ToyKeyStream";
    const MAX_SECURITY_STRENGTH: bouncycastle_core::security_strength::SecurityStrength =
        bouncycastle_core::security_strength::SecurityStrength::_128bit;
}

impl KeyStream<12, 16> for ToyKeyStream {
    fn remaining_blocks(&self) -> u64 {
        u64::MAX
    }
    fn apply_blocks(&mut self, blocks: &mut [[u8; 16]]) {
        for block in blocks.iter_mut() {
            block.iter_mut().for_each(|b| *b ^= self.next);
            self.next = self.next.wrapping_add(1);
        }
    }
}

impl bouncycastle_symmetric::stream::hazmat::PermutationFreeKeyStream for ToyKeyStream {}

/// The panic of a mode's step over `Toy`, and of `Toy`'s own `assert_operational`: `Toy` has no
/// check in its block methods and does not override the hook, so this is the provided body of
/// `BlockPermutation::assert_operational`, which names the permutation.
fn toy_stopped() -> String {
    stopped("Toy")
}

/// Keys of the module's modes over `Toy`, and workers of them part way through a message, are
/// made and used; then `fail` puts the module in the error state, and every one of them stops:
/// no worker is made from the keys, no one-shot runs, and each worker refuses its next step, the
/// ones that need no block call for it included. The same holds for the hazmat `Mode` traits
/// called directly, which do not pass the gate of a key's constructor, and for a stream cipher
/// over a keystream from outside the crate.
///
/// `Toy` itself is the caller's cipher and not a service of the module: its block methods run
/// in the error state as before.
pub fn assert_modes_over_a_foreign_cipher_stop(fail: impl FnOnce()) {
    use bouncycastle_core::hazmat::{
        BlockIVEncryptionKey, ECBDecryptionKey, ECBEncryptionKey, FixedSeedRNG, Mode,
        SymmetricDecryptMode, SymmetricEncryptMode,
    };
    use bouncycastle_core::security_strength::SecurityStrength;
    use bouncycastle_core::symmetric_key::{
        AEADDeclaredDecryptionKey, BlockDecryptionKey, BlockEncryptionKey, KeyUnwrappingKey,
        KeyWrappingKey,
    };
    use bouncycastle_core::traits::{KeyUnwrapper, KeyWrapper};
    use bouncycastle_symmetric::modes::hazmat::ecb::ECB;
    use bouncycastle_symmetric::modes::hazmat::inverse_cipher::InverseCipher;
    use bouncycastle_symmetric::modes::{Blocks, CCM, CFB, CFB8, KW};
    use bouncycastle_symmetric::stream::StreamCipher;
    use bouncycastle_symmetric::stream::hazmat::stream_cipher_over;

    let mac = material::<TOY_LEN>(KeyType::MACKey);
    let toy = <Toy as KeyExpansion<TOY_LEN>>::new(&cipher()).unwrap();
    let cbc: BlockCipherKey<Toy, CBC<NoPadding>> =
        BlockCipherKey::from_key_material(&cipher()).unwrap();
    let ctr: BlockCipherKey<Toy, CTR> = BlockCipherKey::from_key_material(&cipher()).unwrap();
    let gcm: BlockCipherKey<Toy, GCM> = BlockCipherKey::from_key_material(&cipher()).unwrap();
    let cmac: BlockCipherKey<Toy, CMAC> = BlockCipherKey::from_key_material(&mac).unwrap();
    let kw: BlockCipherKey<Toy, KW> = BlockCipherKey::from_key_material(&cipher()).unwrap();
    let ccm: BlockCipherKey<Toy, CCM> = BlockCipherKey::from_key_material(&cipher()).unwrap();
    let ecb: BlockCipherKey<Toy, ECB<Blocks>> =
        BlockCipherKey::from_key_material(&cipher()).unwrap();
    let blocks: BlockCipherKey<Toy, CBC<Blocks>> =
        BlockCipherKey::from_key_material(&cipher()).unwrap();
    let xts: XTSKey<Toy> = XTSKey::from_key_material(&cipher::<32>()).unwrap();
    let cfb: BlockCipherKey<Toy, CFB> = BlockCipherKey::from_key_material(&cipher()).unwrap();
    let cfb8: BlockCipherKey<Toy, CFB8> = BlockCipherKey::from_key_material(&cipher()).unwrap();
    // The hazmat route to a mode: no key object, so no gate of a key's constructor.
    let state = <CBC<NoPadding> as Mode<Toy>>::key_state(toy.clone(), SecurityStrength::_128bit);

    // Workers, each part way through a message.
    let mut ctr_enc = ctr.create_encryptor_nonce(&[1; CTR_NONCE_LEN]);
    assert_eq!(ctr_enc.do_encrypt_inplace(&mut [0u8; 3]), Ok(3));
    let mut cbc_dec = cbc.create_decryptor(&[1; 16]);
    assert_eq!(cbc_dec.do_decrypt_out(&[0u8; 3], &mut [0u8; 16]), Ok(0));
    let mut gcm_enc = gcm.create_encryptor_nonce(&[1; GCM_NONCE_LEN]);
    gcm_enc.do_update_aad(b"ad").unwrap();
    let gcm_final = gcm.create_encryptor_nonce(&[2; GCM_NONCE_LEN]);
    let mut cmac_gen = cmac.create_generator();
    cmac_gen.do_update(b"abc");
    let wrapper = kw.create_wrapper();
    let unwrapper = kw.create_unwrapper();
    let wrapped = kw.wrap(&[7u8; 16]).unwrap();
    // What the two one-shots answer before they make a worker, while the module runs.
    let zeroized = KeyMaterial::<16>::new();
    assert_eq!(
        kw.wrap_key_out(&zeroized, &mut [0u8; 24]),
        Err(KeyMaterialError::ActingOnZeroizedKey.into())
    );
    assert_eq!(
        ccm.decrypt_out(&[1; 12], b"", &[0u8; 3], &mut [0u8; 3]),
        Err(SymmetricCipherError::DecryptionFailed)
    );
    // And the block one-shots, given data that is not whole blocks.
    let unaligned = Err(SymmetricCipherError::DataNotBlockAligned);
    let mut rng = FixedSeedRNG::new([0u8; 16]);
    assert_eq!(
        BlockEncryptionKey::encrypt_inplace(&blocks, &mut rng, &mut [0u8; 3]).map(|_| 0),
        unaligned
    );
    assert_eq!(BlockDecryptionKey::decrypt_inplace(&blocks, &[1; 16], &mut [0u8; 3]), unaligned);
    assert_eq!(
        BlockIVEncryptionKey::encrypt_inplace_iv(&blocks, &[1; 16], &mut [0u8; 3]),
        unaligned
    );
    assert_eq!(ECBEncryptionKey::encrypt_inplace(&ecb, &mut [0u8; 3]), unaligned);
    assert_eq!(ECBDecryptionKey::decrypt_inplace(&ecb, &mut [0u8; 3]), unaligned);
    assert_eq!(ccm.decrypt(&[1; 12], b"", &[0u8; 3]), Err(SymmetricCipherError::DecryptionFailed));
    let mut hazmat_dec =
        <CBC<NoPadding> as SymmetricDecryptMode<Toy, TOY_LEN, 16, 16>>::decrypt_init(
            &state, &[1; 16],
        );
    let mut stream: StreamCipher<ToyKeyStream, Encrypting, 12, 16> =
        stream_cipher_over(ToyKeyStream { next: 1 });
    assert_eq!(stream.do_encrypt_inplace(&mut [0u8; 3]), Ok(3));
    // Workers of the stream modes with nothing left to do but finish.
    let (_, cfb_enc) = cfb.create_encryptor(&mut rng).unwrap();
    let cfb_dec = cfb.create_decryptor(&[1; 16]);
    let (_, cfb8_enc) = cfb8.create_encryptor(&mut rng).unwrap();
    let cfb8_dec = cfb8.create_decryptor(&[1; 16]);
    let ctr_dec = ctr.create_decryptor(&[1; CTR_NONCE_LEN]);

    fail();

    // The caller's cipher runs, and says through the provided hook that the module does not.
    let mut block = [0u8; TOY_LEN];
    toy.encrypt_block(&mut block);
    toy.decrypt_block(&mut block);
    assert_eq!(block, [0u8; TOY_LEN]);
    assert_eq!(panic_message(|| toy.assert_operational()), toy_stopped());
    assert_eq!(
        panic_message(|| InverseCipher::new(toy.clone()).assert_operational()),
        toy_stopped()
    );

    // No worker is made from a key that exists, and no one-shot runs.
    assert_eq!(panic_message(|| cbc.create_decryptor(&[1; 16])), toy_stopped());
    assert_eq!(panic_message(|| cbc.decrypt(&[0u8; 16], &[0u8; 16])), toy_stopped());
    assert_eq!(panic_message(|| ctr.create_encryptor_nonce(&[1; CTR_NONCE_LEN])), toy_stopped());
    assert_eq!(panic_message(|| gcm.create_encryptor_nonce(&[1; GCM_NONCE_LEN])), toy_stopped());
    assert_eq!(panic_message(|| gcm.decrypt(&[1; GCM_NONCE_LEN], b"", &[0u8; 16])), toy_stopped());
    assert_eq!(panic_message(|| cmac.mac(b"m")), toy_stopped());
    assert_eq!(panic_message(|| cmac.verify(b"m", &[0u8; 16])), toy_stopped());
    assert_eq!(panic_message(|| kw.create_wrapper()), toy_stopped());
    assert_eq!(panic_message(|| kw.create_unwrapper()), toy_stopped());
    // Nor a one-shot that would answer before it made a worker: a zeroized key to wrap, and a
    // CCM ciphertext too short for a tag.
    assert_eq!(panic_message(|| kw.wrap_key_out(&zeroized, &mut [0u8; 24])), toy_stopped());
    assert_eq!(panic_message(|| kw.wrap_key::<24>(&zeroized)), toy_stopped());
    // These name the mode: the one-shot asks before the worker, which names the cipher, is
    // made.
    let ccm_stopped = stopped(<CCM as Mode<Toy>>::ALG_NAME);
    assert_eq!(
        panic_message(|| ccm.decrypt_out(&[1; 12], b"", &[0u8; 3], &mut [0u8; 3])),
        ccm_stopped
    );
    assert_eq!(panic_message(|| ccm.decrypt(&[1; 12], b"", &[0u8; 3])), ccm_stopped);
    // Nor a block one-shot given data that is not whole blocks.
    let cbc_stopped = stopped(<CBC<Blocks> as Mode<Toy>>::ALG_NAME);
    let ecb_stopped = stopped(<ECB<Blocks> as Mode<Toy>>::ALG_NAME);
    assert_eq!(
        panic_message(|| BlockEncryptionKey::encrypt_inplace(&blocks, &mut rng, &mut [0u8; 3])),
        cbc_stopped
    );
    assert_eq!(
        panic_message(|| BlockDecryptionKey::decrypt_inplace(&blocks, &[1; 16], &mut [0u8; 3])),
        cbc_stopped
    );
    assert_eq!(
        panic_message(|| BlockIVEncryptionKey::encrypt_inplace_iv(
            &blocks, &[1; 16], &mut [0u8; 3]
        )),
        cbc_stopped
    );
    assert_eq!(
        panic_message(|| ECBEncryptionKey::encrypt_inplace(&ecb, &mut [0u8; 3])),
        ecb_stopped
    );
    assert_eq!(
        panic_message(|| ECBDecryptionKey::decrypt_inplace(&ecb, &mut [0u8; 3])),
        ecb_stopped
    );
    assert_eq!(panic_message(|| xts.encrypt_inplace(&[0u8; 16], &mut [0u8; 16])), toy_stopped());
    assert_eq!(panic_message(|| xts.decrypt_inplace(&[0u8; 16], &mut [0u8; 16])), toy_stopped());
    // Nor through the `Mode` traits, over a key state made before the failure.
    assert_eq!(
        panic_message(|| {
            <CBC<NoPadding> as SymmetricEncryptMode<Toy, TOY_LEN, 16, 16>>::encrypt_init_nonce(
                &state, &[1; 16],
            )
        }),
        toy_stopped()
    );

    // Nor is the key state of a mode that enciphers a block for it made.
    assert_eq!(
        panic_message(|| <GCM as Mode<Toy>>::key_state(toy.clone(), SecurityStrength::_128bit)),
        toy_stopped()
    );
    assert_eq!(
        panic_message(|| <CMAC as Mode<Toy>>::key_state(toy.clone(), SecurityStrength::_128bit)),
        toy_stopped()
    );
    assert_eq!(
        panic_message(|| <GMAC as Mode<Toy>>::key_state(toy.clone(), SecurityStrength::_128bit)),
        toy_stopped()
    );

    // The workers. Three bytes of keystream are left in the CTR worker and three bytes are
    // buffered in the CBC one, the GCM tag needs no block, and CMAC buffers less than a block:
    // none of these steps makes a block call.
    assert_eq!(panic_message(|| ctr_enc.do_encrypt_inplace(&mut [0u8; 3])), toy_stopped());
    assert_eq!(panic_message(|| cbc_dec.do_decrypt_out(&[0u8; 3], &mut [0u8; 16])), toy_stopped());
    assert_eq!(
        panic_message(|| hazmat_dec.do_decrypt_out(&[0u8; 3], &mut [0u8; 16])),
        toy_stopped()
    );
    assert_eq!(panic_message(|| gcm_enc.do_update_aad(b"ad")), toy_stopped());
    assert_eq!(
        panic_message(|| gcm_final.do_encrypt_final_detached_out(&mut [0u8; 16])),
        toy_stopped()
    );
    assert_eq!(panic_message(|| cmac_gen.do_update(b"abc")), toy_stopped());
    assert_eq!(panic_message(|| cmac_gen.do_final()), toy_stopped());
    assert_eq!(panic_message(|| wrapper.wrap_out(&[7u8; 16], &mut [0u8; 24])), toy_stopped());
    assert_eq!(panic_message(|| unwrapper.unwrap_out(&wrapped, &mut [0u8; 16])), toy_stopped());
    // The stream cipher over the foreign keystream, with keystream left from its first call.
    assert_eq!(panic_message(|| stream.do_encrypt_inplace(&mut [0u8; 3])), stopped("ToyKeyStream"));
    // A stream mode's final holds nothing back and gives nothing out, and asks first.
    assert_eq!(panic_message(|| stream.do_encrypt_final()), stopped("ToyKeyStream"));
    assert_eq!(panic_message(|| ctr_enc.do_encrypt_final()), toy_stopped());
    assert_eq!(panic_message(|| ctr_dec.do_decrypt_final()), toy_stopped());
    assert_eq!(panic_message(|| cfb_enc.do_encrypt_final()), toy_stopped());
    assert_eq!(panic_message(|| cfb_dec.do_decrypt_final()), toy_stopped());
    assert_eq!(panic_message(|| cfb8_enc.do_encrypt_final()), toy_stopped());
    assert_eq!(panic_message(|| cfb8_dec.do_decrypt_final()), toy_stopped());
}
