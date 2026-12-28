//! The engines on the same random inputs: `Bitsliced`, the portable reference, against the
//! default on this target, which is `Hardware` on a build that declares the instructions and
//! `Detected` on one that asks the CPU (where it is `Hardware` on any CPU with the instructions).
//!
//! The known-answer suites in this directory already run on whichever engine is the default,
//! so on these builds they exercise `Hardware`. This file adds the randomised comparison for every
//! key size, both directions and all three widths, and pins which engine the default is.

// With `fips`, a key on `Bitsliced` is refused in a process that runs AES on the CPU's
// instructions (`aes_fips_named_engine_tests.rs`), so this comparison is built without it, as
// `cargo test -p bouncycastle-symmetric` builds the crate.
#![cfg(not(feature = "fips"))]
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

use bouncycastle_core::hazmat::{ElectronicCodeBook, KeyExpansion};
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::traits::RNG;
use bouncycastle_rng::DefaultRNG;
use bouncycastle_symmetric::aes::hazmat::engine::{Bitsliced, DefaultEngine};
use bouncycastle_symmetric::aes::hazmat::{
    AES128Internal, AES192Internal, AES256Internal, AESInternal,
};
use bouncycastle_symmetric::aes::{AES128Params, AES192Params, AES256Params};

type Block = [u8; 16];

fn random_key<const N: usize>(rng: &mut DefaultRNG) -> KeyMaterial<N> {
    let mut bytes = [0u8; N];
    rng.next_bytes_out(&mut bytes).unwrap();
    KeyMaterial::<N>::from_bytes_as_type(&bytes, KeyType::SymmetricCipherKey).unwrap()
}

fn random_blocks(rng: &mut DefaultRNG) -> [Block; 4] {
    let mut blocks = [[0u8; 16]; 4];
    for block in blocks.iter_mut() {
        rng.next_bytes_out(block).unwrap();
    }
    blocks
}

/// Runs both engines over the same key and blocks through all ten entry points and demands
/// byte-identical results, in both directions.
fn agree<const K: usize, A, B>(rng: &mut DefaultRNG)
where
    A: ElectronicCodeBook<K, 16>,
    B: ElectronicCodeBook<K, 16>,
{
    let key = random_key::<K>(rng);
    let a = A::new(&key).unwrap();
    let b = B::new(&key).unwrap();
    let plaintext = random_blocks(rng);

    let eight: [Block; 8] = {
        let second = random_blocks(rng);
        core::array::from_fn(|i| if i < 4 { plaintext[i] } else { second[i - 4] })
    };
    let mut eight_a = eight;
    let mut eight_b = eight;
    a.encrypt_8blocks(&mut eight_a);
    b.encrypt_8blocks(&mut eight_b);
    assert_eq!(eight_a, eight_b, "encrypt_8blocks");
    a.decrypt_8blocks(&mut eight_a);
    b.decrypt_8blocks(&mut eight_b);
    assert_eq!(eight_a, eight, "decrypt_8blocks, engine A");
    assert_eq!(eight_b, eight, "decrypt_8blocks, engine B");

    let sixteen: [Block; 16] = {
        let more = [random_blocks(rng), random_blocks(rng)];
        core::array::from_fn(|i| if i < 8 { eight[i] } else { more[(i - 8) / 4][i % 4] })
    };
    let mut sixteen_a = sixteen;
    let mut sixteen_b = sixteen;
    a.encrypt_16blocks(&mut sixteen_a);
    b.encrypt_16blocks(&mut sixteen_b);
    assert_eq!(sixteen_a, sixteen_b, "encrypt_16blocks");
    a.decrypt_16blocks(&mut sixteen_a);
    b.decrypt_16blocks(&mut sixteen_b);
    assert_eq!(sixteen_a, sixteen, "decrypt_16blocks, engine A");
    assert_eq!(sixteen_b, sixteen, "decrypt_16blocks, engine B");

    let mut four_a = plaintext;
    let mut four_b = plaintext;
    a.encrypt_4blocks(&mut four_a);
    b.encrypt_4blocks(&mut four_b);
    assert_eq!(four_a, four_b, "encrypt_4blocks");
    let ciphertext = four_a;
    a.decrypt_4blocks(&mut four_a);
    b.decrypt_4blocks(&mut four_b);
    assert_eq!(four_a, plaintext, "decrypt_4blocks, engine A");
    assert_eq!(four_b, plaintext, "decrypt_4blocks, engine B");

    for i in [0, 2] {
        let mut pair_a = [plaintext[i], plaintext[i + 1]];
        let mut pair_b = pair_a;
        a.encrypt_2blocks(&mut pair_a);
        b.encrypt_2blocks(&mut pair_b);
        assert_eq!(pair_a, [ciphertext[i], ciphertext[i + 1]], "encrypt_2blocks, engine A");
        assert_eq!(pair_b, pair_a, "encrypt_2blocks");
        a.decrypt_2blocks(&mut pair_a);
        b.decrypt_2blocks(&mut pair_b);
        assert_eq!(pair_a, [plaintext[i], plaintext[i + 1]], "decrypt_2blocks, engine A");
        assert_eq!(pair_b, pair_a, "decrypt_2blocks");
    }

    for i in 0..4 {
        let mut one_a = plaintext[i];
        let mut one_b = plaintext[i];
        a.encrypt_block(&mut one_a);
        b.encrypt_block(&mut one_b);
        assert_eq!(one_a, ciphertext[i], "encrypt_block, engine A");
        assert_eq!(one_b, one_a, "encrypt_block");
        a.decrypt_block(&mut one_a);
        b.decrypt_block(&mut one_b);
        assert_eq!(one_a, plaintext[i], "decrypt_block, engine A");
        assert_eq!(one_b, one_a, "decrypt_block");
    }
}

#[test]
fn engines_agree_for_aes128_on_random_keys_and_blocks() {
    let mut rng = DefaultRNG::default();
    for _ in 0..200 {
        agree::<
            16,
            AESInternal<AES128Params, Bitsliced<AES128Params>>,
            AESInternal<AES128Params, DefaultEngine<AES128Params>>,
        >(&mut rng);
    }
}

#[test]
fn engines_agree_for_aes192_on_random_keys_and_blocks() {
    let mut rng = DefaultRNG::default();
    for _ in 0..200 {
        agree::<
            24,
            AESInternal<AES192Params, Bitsliced<AES192Params>>,
            AESInternal<AES192Params, DefaultEngine<AES192Params>>,
        >(&mut rng);
    }
}

#[test]
fn engines_agree_for_aes256_on_random_keys_and_blocks() {
    let mut rng = DefaultRNG::default();
    for _ in 0..200 {
        agree::<
            32,
            AESInternal<AES256Params, Bitsliced<AES256Params>>,
            AESInternal<AES256Params, DefaultEngine<AES256Params>>,
        >(&mut rng);
    }
}

/// On a build that declares the instructions the default engine is `Hardware`: the aliases are
/// the `Hardware` instantiations, which the compiler checks here, and they carry both schedules,
/// which the sizes check.
#[cfg(any(
    all(target_arch = "aarch64", target_feature = "aes"),
    all(
        target_arch = "x86_64",
        target_feature = "aes",
        target_feature = "pclmulqdq",
        target_feature = "sse4.1"
    )
))]
#[test]
fn the_default_engine_on_this_target_is_hardware() {
    use bouncycastle_symmetric::aes::hazmat::engine::Hardware;
    fn is_hardware_128(_: &AESInternal<AES128Params, Hardware<AES128Params>>) {}
    fn is_hardware_192(_: &AESInternal<AES192Params, Hardware<AES192Params>>) {}
    fn is_hardware_256(_: &AESInternal<AES256Params, Hardware<AES256Params>>) {}
    let mut rng = DefaultRNG::default();
    is_hardware_128(&AES128Internal::new(&random_key::<16>(&mut rng)).unwrap());
    is_hardware_192(&AES192Internal::new(&random_key::<24>(&mut rng)).unwrap());
    is_hardware_256(&AES256Internal::new(&random_key::<32>(&mut rng)).unwrap());
    // The encryption schedule `w` alone (decryption makes `dw` for each call), and on x86-64 the
    // one-byte CPU proof, which carries the tier there, with three zero bytes in place of padding.
    let proof = if cfg!(target_arch = "x86_64") { 4 } else { 0 };
    assert_eq!(size_of::<AES128Internal>(), 11 * 16 + proof);
    assert_eq!(size_of::<AES192Internal>(), 13 * 16 + proof);
    assert_eq!(size_of::<AES256Internal>(), 15 * 16 + proof);
    assert_eq!(size_of::<AESInternal<AES128Params, Bitsliced<AES128Params>>>(), 44 * 4);
}

/// On a build that asks the CPU, the default engine is `Detected`, and the process runs AES on
/// the CPU's instructions exactly when the CPU has them.
#[cfg(not(any(
    all(target_arch = "aarch64", target_feature = "aes"),
    all(
        target_arch = "x86_64",
        target_feature = "aes",
        target_feature = "pclmulqdq",
        target_feature = "sse4.1"
    )
)))]
#[test]
fn the_default_engine_on_this_target_is_detected_and_follows_the_cpu() {
    use bouncycastle_symmetric::aes::hazmat::engine::Detected;
    fn is_detected_128(_: &AESInternal<AES128Params, Detected<AES128Params>>) {}
    fn is_detected_192(_: &AESInternal<AES192Params, Detected<AES192Params>>) {}
    fn is_detected_256(_: &AESInternal<AES256Params, Detected<AES256Params>>) {}
    let mut rng = DefaultRNG::default();
    is_detected_128(&AES128Internal::new(&random_key::<16>(&mut rng)).unwrap());
    is_detected_192(&AES192Internal::new(&random_key::<24>(&mut rng)).unwrap());
    is_detected_256(&AES256Internal::new(&random_key::<32>(&mut rng)).unwrap());

    #[cfg(target_arch = "aarch64")]
    let has_aes = std::arch::is_aarch64_feature_detected!("aes")
        && std::arch::is_aarch64_feature_detected!("pmull");
    #[cfg(target_arch = "x86_64")]
    let has_aes = std::arch::is_x86_feature_detected!("aes")
        && std::arch::is_x86_feature_detected!("pclmulqdq")
        && std::arch::is_x86_feature_detected!("sse4.1");
    // The engine cap can only take the instructions away.
    let capped = std::env::var("BC_AES_ENGINE").as_deref() == Ok("portable");
    assert_eq!(bouncycastle_symmetric::aes::engine_name() != "portable", has_aes && !capped);
}
