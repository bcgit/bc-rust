//! `AES*Key<KW_INV>` and `AES*Key<KWP_INV>`, key wrap with the inverse cipher as the designated
//! cipher function (SP 800-38F Sec 5.1), against NIST CAVP's SP 800-38F vectors, and what the
//! inverse-cipher keys and aliases resolve to.
//!
//! # Where the vectors come from
//!
//! The twelve AES `*_inv.txt` files of `kwtestvectors.zip` from the CAVP Key Wrap page ("Key Wrap
//! Validation System" sample vectors, CAVS 17.4), read from
//! `bc-test-data/crypto/aes_tdes_vectors/AES` through the framework's `bc_test_data` loader;
//! without `bc-test-data` beside this repository the vector tests print a warning and pass. The
//! zip's `Readme.txt`: "for KW-AE, 'inv' at end of file name indicates AES inverse cipher
//! transformation used" and "for KW-AD, 'inv' at end of file name indicates AES forward cipher
//! transformation used (i.e., authenticated decryption of ciphertext that has been *encrypted
//! using AES inverse cipher function*)" -- in Sec 5.1 terms, the inverse cipher is the designated
//! cipher function `CIPH_K` in every `*_inv` file, which is what `KW_INV` and `KWP_INV` implement.
//!
//! Each file carries five `[PLAINTEXT LENGTH = n]` sections of 100 trials: 128, 192, 256, 320
//! and 4096 bits for KW; 8, 64, 72, 248 and 4096 bits for KWP, so including the one-semiblock
//! case that Algorithm 5 step 5 enciphers with a single `CIPH_K` call rather than through `W`.
//! The `*_AE_*` files give `K`, `P` and `C`; the `*_AD_*` files give `K`, `C` and either `P` or
//! `FAIL`, 20 forgeries per section. (`bc-test-data`'s ACVP sets, run in
//! `aes_kw_bc-test-data.rs`, have no `kwCipher: "inverse"` groups.)
//!
//! The shared key-wrap and construction suites run over `KW_INV` and `KWP_INV` for every 128-bit
//! cipher through `cipher-test-framework`'s `mode_keys`, called from `aes_mode_key_tests.rs` and
//! its siblings.

use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_core::hazmat::Mode;
use bouncycastle_core::hex;
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::symmetric_key::{FromKeyMaterial, KeyUnwrappingKey, KeyWrappingKey};
use bouncycastle_core::traits::Algorithm;
use bouncycastle_core_test_framework::test_data_loaders::bc_test_data;
use bouncycastle_symmetric::BlockCipherKey;
use bouncycastle_symmetric::aes::hazmat::{AES128Internal, AES192Internal, AES256Internal};
use bouncycastle_symmetric::aes::{
    AES_KW_INV_128, AES_KW_INV_192, AES_KW_INV_256, AES_KWP_INV_128, AES_KWP_INV_192,
    AES_KWP_INV_256, AES128Key, AES192Key, AES256Key,
};
use bouncycastle_symmetric::modes::{KW, KW_INV, KWP, KWP_INV};
use bouncycastle_symmetric::{Decrypting, Encrypting};

const CAVP_DIR: &str = "crypto/aes_tdes_vectors/AES";

/// One trial: `plaintext` is `None` for a `FAIL` line.
#[derive(Default)]
struct Case {
    len_bits: usize,
    count: u32,
    key: Vec<u8>,
    plaintext: Option<Vec<u8>>,
    ciphertext: Vec<u8>,
}

/// Parses a CAVS sample file: `[PLAINTEXT LENGTH = n]` headers, `COUNT = n` starting a case,
/// `K`, `P` and `C` hex fields, and a bare `FAIL` line.
fn parse(text: &str) -> Vec<Case> {
    let mut cases: Vec<Case> = Vec::new();
    let mut len_bits = 0;
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(header) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            let n = header.strip_prefix("PLAINTEXT LENGTH = ").expect("a plaintext length header");
            len_bits = n.parse().expect("a decimal length");
            continue;
        }
        if line == "FAIL" {
            let case = cases.last_mut().expect("a FAIL after a COUNT");
            assert!(case.plaintext.is_none(), "FAIL on a case that has a plaintext");
            continue;
        }
        let (name, value) = line.split_once(" = ").expect("`NAME = value` line");
        if name == "COUNT" {
            cases.push(Case {
                len_bits,
                count: value.parse().expect("a decimal COUNT"),
                ..Default::default()
            });
            continue;
        }
        let case = cases.last_mut().expect("a field before any COUNT");
        let bytes = hex::decode(value).expect("hex field");
        match name {
            "K" => case.key = bytes,
            "P" => case.plaintext = Some(bytes),
            "C" => case.ciphertext = bytes,
            other => panic!("unexpected field {other}"),
        }
    }
    cases
}

fn load(file: &str) -> Option<Vec<Case>> {
    let cases = parse(&bc_test_data(CAVP_DIR, file)?);
    assert_eq!(cases.len(), 500, "{file}: five sections of 100 trials");
    println!("{file}: {} cases found under bc-test-data/{CAVP_DIR}", cases.len());
    Some(cases)
}

/// `[PLAINTEXT LENGTH = n] COUNT = c` of `file`, for an assertion's message.
fn at(file: &str, case: &Case) -> String {
    format!("{file} [PLAINTEXT LENGTH = {}] COUNT = {}", case.len_bits, case.count)
}

/// `bytes` as a KEK bound to the mode `M`, over the permutation `P` with `N`-byte keys.
fn kek_from<P, M, const N: usize>(bytes: &[u8]) -> BlockCipherKey<P, M>
where
    M: Mode<P>,
    BlockCipherKey<P, M>: FromKeyMaterial<N>,
{
    assert_eq!(bytes.len(), N, "KEK length");
    let material = KeyMaterial::<N>::from_bytes_as_type(bytes, KeyType::SymmetricCipherKey)
        .expect("a symmetric cipher key");
    FromKeyMaterial::from_key_material(&material).expect("a valid KEK")
}

/// The case's KEK.
fn kek<P, M, const N: usize>(case: &Case) -> BlockCipherKey<P, M>
where
    M: Mode<P>,
    BlockCipherKey<P, M>: FromKeyMaterial<N>,
{
    kek_from(&case.key)
}

/// A KEK for the tests that need a key and no vector: `N` bytes counting up from `first`.
fn fixed_kek<P, M, const N: usize>(first: u8) -> BlockCipherKey<P, M>
where
    M: Mode<P>,
    BlockCipherKey<P, M>: FromKeyMaterial<N>,
{
    kek_from(&core::array::from_fn::<u8, N, _>(|i| first + i as u8))
}

/// KW-AE / KWP-AE: wrapping `P` gives exactly `C`, and `C` unwraps back to `P`.
fn run_ae<K, const N: usize>(file: &str, kek: impl Fn(&Case) -> K)
where
    K: KeyWrappingKey<N> + KeyUnwrappingKey<N>,
{
    let Some(cases) = load(file) else { return };
    for case in &cases {
        let where_ = at(file, case);
        let kek = kek(case);
        let p = case.plaintext.as_ref().expect("an AE case has a plaintext");
        let c = &case.ciphertext;
        assert_eq!(p.len() * 8, case.len_bits, "{where_}: plaintext length");

        let mut wrapped = vec![0u8; kek.wrap_out_len(p.len())];
        let n = kek.wrap_out(p, &mut wrapped).unwrap();
        assert_eq!(wrapped[..n], c[..], "{where_}: wrap");

        let mut unwrapped = vec![0u8; kek.unwrap_out_max_len(c.len())];
        let n = kek.unwrap_out(c, &mut unwrapped).unwrap();
        assert_eq!(unwrapped[..n], p[..], "{where_}: unwrap");
    }
}

/// KW-AD / KWP-AD: `C` unwraps to `P`, or is rejected with `DecryptionFailed` where the file
/// says `FAIL`, leaving the output buffer zeroed.
fn run_ad<K, const N: usize>(file: &str, kek: impl Fn(&Case) -> K)
where
    K: KeyUnwrappingKey<N>,
{
    let Some(cases) = load(file) else { return };
    let mut forgeries = 0;
    for case in &cases {
        let where_ = at(file, case);
        let kek = kek(case);
        let c = &case.ciphertext;
        let mut unwrapped = vec![0xFFu8; kek.unwrap_out_max_len(c.len())];
        let result = kek.unwrap_out(c, &mut unwrapped);
        match &case.plaintext {
            Some(p) => {
                let n = result.unwrap_or_else(|e| panic!("{where_}: {e:?}"));
                assert_eq!(unwrapped[..n], p[..], "{where_}: unwrap");
                assert_eq!(n * 8, case.len_bits, "{where_}: length");
            }
            None => {
                assert!(
                    matches!(result, Err(SymmetricCipherError::DecryptionFailed)),
                    "{where_}: a FAIL case must be rejected, got {result:?}"
                );
                assert!(unwrapped.iter().all(|&b| b == 0), "{where_}: scrubbed");
                forgeries += 1;
            }
        }
    }
    assert_eq!(forgeries, 100, "{file}: 20 forgeries in each of the five sections");
}

#[test]
fn kw_ae_inverse_cipher() {
    run_ae("KW_AE_128_inv.txt", kek::<AES128Internal, KW_INV, 16>);
    run_ae("KW_AE_192_inv.txt", kek::<AES192Internal, KW_INV, 24>);
    run_ae("KW_AE_256_inv.txt", kek::<AES256Internal, KW_INV, 32>);
}

#[test]
fn kw_ad_inverse_cipher() {
    run_ad("KW_AD_128_inv.txt", kek::<AES128Internal, KW_INV, 16>);
    run_ad("KW_AD_192_inv.txt", kek::<AES192Internal, KW_INV, 24>);
    run_ad("KW_AD_256_inv.txt", kek::<AES256Internal, KW_INV, 32>);
}

#[test]
fn kwp_ae_inverse_cipher() {
    run_ae("KWP_AE_128_inv.txt", kek::<AES128Internal, KWP_INV, 16>);
    run_ae("KWP_AE_192_inv.txt", kek::<AES192Internal, KWP_INV, 24>);
    run_ae("KWP_AE_256_inv.txt", kek::<AES256Internal, KWP_INV, 32>);
}

#[test]
fn kwp_ad_inverse_cipher() {
    run_ad("KWP_AD_128_inv.txt", kek::<AES128Internal, KWP_INV, 16>);
    run_ad("KWP_AD_192_inv.txt", kek::<AES192Internal, KWP_INV, 24>);
    run_ad("KWP_AD_256_inv.txt", kek::<AES256Internal, KWP_INV, 32>);
}

/// The fixed-length one-shots agree with the run-time ones on a CAVP case.
#[test]
fn the_fixed_length_one_shots_match_cavp() {
    let Some(cases) = load("KW_AE_128_inv.txt") else { return };
    let case = cases.iter().find(|c| c.len_bits == 128).expect("a 128-bit case");
    let kw = kek::<AES128Internal, KW_INV, 16>(case);
    let p = case.plaintext.as_ref().unwrap();
    let to_wrap = KeyMaterial::<64>::from_bytes_as_type(p, KeyType::SymmetricCipherKey).unwrap();
    let wrapped: [u8; 24] = kw.wrap_key(&to_wrap).unwrap();
    assert_eq!(wrapped[..], case.ciphertext[..]);
    assert_eq!(kw.unwrap_key::<16, 24>(&wrapped).unwrap()[..], p[..]);

    // KWP's single-block case (Algorithm 5 step 5), 8 bits of key data.
    let Some(cases) = load("KWP_AE_256_inv.txt") else { return };
    let case = cases.iter().find(|c| c.len_bits == 8).expect("an 8-bit case");
    let kwp = kek::<AES256Internal, KWP_INV, 32>(case);
    let p = case.plaintext.as_ref().unwrap();
    let to_wrap = KeyMaterial::<64>::from_bytes_as_type(p, KeyType::SymmetricCipherKey).unwrap();
    let wrapped: [u8; 16] = kwp.wrap_key(&to_wrap).unwrap();
    assert_eq!(wrapped[..], case.ciphertext[..]);
    assert_eq!(kwp.unwrap_key::<1, 16>(&wrapped).unwrap()[..], p[..]);
}

/// The forward-cipher keys reject what the inverse-cipher keys wrap, and the other way round:
/// the designated cipher function is not recorded in the ciphertext, so a mix-up surfaces as an
/// integrity failure.
#[test]
fn the_forward_and_inverse_keys_reject_each_others_ciphertexts() {
    fn rejects<K: KeyUnwrappingKey<N>, const N: usize>(file: &str, kek: &K, case: &Case) {
        let c = &case.ciphertext;
        let mut out = vec![0xFFu8; c.len()];
        assert_eq!(
            kek.unwrap_out(c, &mut out),
            Err(SymmetricCipherError::DecryptionFailed),
            "{}",
            at(file, case)
        );
        assert!(out.iter().all(|&b| b == 0), "{}: scrubbed", at(file, case));
    }
    let Some(cases) = load("KW_AE_128_inv.txt") else { return };
    for case in &cases {
        rejects("KW_AE_128_inv.txt", &kek::<AES128Internal, KW, 16>(case), case);
    }
    let Some(cases) = load("KWP_AE_256_inv.txt") else { return };
    for case in &cases {
        rejects("KWP_AE_256_inv.txt", &kek::<AES256Internal, KWP, 32>(case), case);
    }
    // A forward-cipher wrapping of the same data does not unwrap under the inverse cipher.
    let Some(cases) = load("KW_AE_192_inv.txt") else { return };
    for case in &cases {
        let where_ = at("KW_AE_192_inv.txt", case);
        let p = case.plaintext.as_ref().unwrap();
        let forward = kek::<AES192Internal, KW, 24>(case);
        let mut wrapped = vec![0u8; forward.wrap_out_len(p.len())];
        forward.wrap_out(p, &mut wrapped).unwrap();
        assert_ne!(wrapped, case.ciphertext, "{where_}");
        let inverse = kek::<AES192Internal, KW_INV, 24>(case);
        let mut out = vec![0u8; wrapped.len()];
        assert_eq!(
            inverse.unwrap_out(&wrapped, &mut out),
            Err(SymmetricCipherError::DecryptionFailed),
            "{where_}"
        );
    }
}

/// The keys hand out exactly the aliased workers, which carry the inverse-cipher names and the
/// AES strengths.
#[test]
fn the_keys_hand_out_the_aliased_workers() {
    use bouncycastle_core::security_strength::SecurityStrength::{_128bit, _192bit, _256bit};

    let k128 = fixed_kek::<AES128Internal, KW_INV, 16>(0x40);
    let _: AES_KW_INV_128<'_, Encrypting> = k128.create_wrapper();
    let _: AES_KW_INV_128<'_, Decrypting> = k128.create_unwrapper();
    let k192 = fixed_kek::<AES192Internal, KW_INV, 24>(0x40);
    let _: AES_KW_INV_192<'_, Encrypting> = k192.create_wrapper();
    let _: AES_KW_INV_192<'_, Decrypting> = k192.create_unwrapper();
    let k256 = fixed_kek::<AES256Internal, KW_INV, 32>(0x40);
    let _: AES_KW_INV_256<'_, Encrypting> = k256.create_wrapper();
    let _: AES_KW_INV_256<'_, Decrypting> = k256.create_unwrapper();
    let p128 = fixed_kek::<AES128Internal, KWP_INV, 16>(0x40);
    let _: AES_KWP_INV_128<'_, Encrypting> = p128.create_wrapper();
    let _: AES_KWP_INV_128<'_, Decrypting> = p128.create_unwrapper();
    let p192 = fixed_kek::<AES192Internal, KWP_INV, 24>(0x40);
    let _: AES_KWP_INV_192<'_, Encrypting> = p192.create_wrapper();
    let _: AES_KWP_INV_192<'_, Decrypting> = p192.create_unwrapper();
    let p256 = fixed_kek::<AES256Internal, KWP_INV, 32>(0x40);
    let _: AES_KWP_INV_256<'_, Encrypting> = p256.create_wrapper();
    let _: AES_KWP_INV_256<'_, Decrypting> = p256.create_unwrapper();

    let names_and_strengths = [
        (AES128Key::<KW_INV>::ALG_NAME, AES128Key::<KW_INV>::MAX_SECURITY_STRENGTH),
        (
            AES_KW_INV_128::<'_, Encrypting>::ALG_NAME,
            AES_KW_INV_128::<'_, Encrypting>::MAX_SECURITY_STRENGTH,
        ),
        (
            AES_KW_INV_192::<'_, Decrypting>::ALG_NAME,
            AES_KW_INV_192::<'_, Decrypting>::MAX_SECURITY_STRENGTH,
        ),
        (
            AES_KW_INV_256::<'_, Encrypting>::ALG_NAME,
            AES_KW_INV_256::<'_, Encrypting>::MAX_SECURITY_STRENGTH,
        ),
        (AES192Key::<KWP_INV>::ALG_NAME, AES192Key::<KWP_INV>::MAX_SECURITY_STRENGTH),
        (
            AES_KWP_INV_128::<'_, Decrypting>::ALG_NAME,
            AES_KWP_INV_128::<'_, Decrypting>::MAX_SECURITY_STRENGTH,
        ),
        (
            AES_KWP_INV_192::<'_, Encrypting>::ALG_NAME,
            AES_KWP_INV_192::<'_, Encrypting>::MAX_SECURITY_STRENGTH,
        ),
        (
            AES_KWP_INV_256::<'_, Decrypting>::ALG_NAME,
            AES_KWP_INV_256::<'_, Decrypting>::MAX_SECURITY_STRENGTH,
        ),
        (AES256Key::<KWP_INV>::ALG_NAME, AES256Key::<KWP_INV>::MAX_SECURITY_STRENGTH),
    ];
    assert_eq!(
        names_and_strengths,
        [
            ("AES_KW_INV_128", _128bit),
            ("AES_KW_INV_128", _128bit),
            ("AES_KW_INV_192", _192bit),
            ("AES_KW_INV_256", _256bit),
            ("AES_KWP_INV_192", _192bit),
            ("AES_KWP_INV_128", _128bit),
            ("AES_KWP_INV_192", _192bit),
            ("AES_KWP_INV_256", _256bit),
            ("AES_KWP_INV_256", _256bit),
        ]
    );
}

/// The sizes [`AES_KW_INV_128`]'s docs quote as [`AES_KW_128`]'s: the adapter adds nothing to
/// the key, and the worker is still one borrow.
#[test]
fn sizes() {
    use core::mem::size_of;
    assert_eq!(size_of::<AES128Key<KW_INV>>(), size_of::<AES128Key<KW>>());
    assert_eq!(size_of::<AES192Key<KWP_INV>>(), size_of::<AES192Key<KWP>>());
    assert_eq!(size_of::<AES256Key<KW_INV>>(), size_of::<AES256Internal>() + 4);
    assert_eq!(size_of::<AES_KW_INV_128<'_, Encrypting>>(), size_of::<&AES128Internal>());
    assert_eq!(size_of::<AES_KWP_INV_256<'_, Decrypting>>(), size_of::<&AES256Internal>());
}

/// Equality follows the material, as for the forward-cipher keys.
#[test]
fn keys_compare_equal_exactly_when_their_material_does() {
    let a = fixed_kek::<AES128Internal, KW_INV, 16>(0x40);
    assert!(a == a.clone());
    assert!(a == fixed_kek::<AES128Internal, KW_INV, 16>(0x40));
    assert!(a != fixed_kek::<AES128Internal, KW_INV, 16>(0x41));
}
