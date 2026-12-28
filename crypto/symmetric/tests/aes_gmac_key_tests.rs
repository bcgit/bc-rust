//! `AES*Key<GMAC>`: the key object holding `H`, and the pair it hands out producing exactly what
//! `AES_GCM_*` over AAD alone produces from the same bytes.

use bouncycastle_core::errors::{KeyMaterialError, SymmetricCipherError};
use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::symmetric_key::{
    AEADEncryptionKey, FromKeyMaterial, NonceMACGenerationKey, NonceMACVerificationKey,
};
use bouncycastle_core::traits::{MACGenerator, MACVerifier};
use bouncycastle_symmetric::aes::hazmat::{AES128Internal, AES192Internal};
use bouncycastle_symmetric::aes::{
    AES_GCM_128, AES_GMAC_128, AES_GMAC_192, AES128Key, AES192Key, AES256Key,
};
use bouncycastle_symmetric::modes::{GCM, GCM_NONCE_LEN, GCMKeyState, GMAC, GMACWorker};
use bouncycastle_symmetric::{Decrypting, Encrypting};

const NONCE: [u8; GCM_NONCE_LEN] = [0x5A; GCM_NONCE_LEN];
const MSG: &[u8] = b"The quick brown fox jumps over the lazy dog";

fn material<const N: usize>(fill: u8, key_type: KeyType) -> KeyMaterial<N> {
    KeyMaterial::<N>::from_bytes_as_type(&[fill; N], key_type).expect("key material")
}

fn rng() -> FixedSeedRNG<[u8; GCM_NONCE_LEN]> {
    FixedSeedRNG::new(NONCE)
}

/// The tag a generator gives over `msg`.
fn tag_of<const N: usize>(mut generator: impl MACGenerator<N>, msg: &[u8]) -> [u8; N] {
    generator.do_update(msg);
    generator.do_final()
}

/// The key object and GCM over AAD alone give one tag, at every key length and through both
/// generator constructors.
#[test]
fn the_key_and_the_other_routes_agree_at_every_key_length() {
    macro_rules! agree {
        ($key:ty, $alias:ident, $klen:literal, $fill:literal) => {{
            let mac_key = material::<$klen>($fill, KeyType::MACKey);
            let key = <$key>::from_key_material(&mac_key).unwrap();
            let (nonce, gen_) = key.create_generator(&mut rng()).unwrap();
            assert_eq!(nonce, NONCE);
            let tag = tag_of(gen_, MSG);
            assert_eq!(key.mac_nonce(&NONCE, MSG), tag, "{} supplied nonce", $klen);
            assert!(key.verify(&NONCE, MSG, &tag).is_ok());
            assert!(key.verify(&NONCE, b"another message", &tag).is_err());
            tag
        }};
    }
    let tag128 = agree!(AES128Key<GMAC>, AES_GMAC_128, 16, 0x11);
    agree!(AES192Key<GMAC>, AES_GMAC_192, 24, 0x22);
    agree!(AES256Key<GMAC>, AES_GMAC_256, 32, 0x33);

    // And GCM over the same bytes as a cipher key, with the message as AAD and no payload.
    let (nonce, _, from_gcm) =
        AES128Key::<GCM>::from_key_material(&material::<16>(0x11, KeyType::SymmetricCipherKey))
            .unwrap()
            .encrypt_detached_out(&mut rng(), MSG, &[], &mut [])
            .unwrap();
    assert_eq!((nonce, from_gcm), (NONCE, tag128));
}

/// A 96-bit-tag key gives the 128-bit tag's prefix.
#[test]
fn a_shorter_tag_is_the_prefix() {
    let k = material::<16>(0x44, KeyType::MACKey);
    let full = AES128Key::<GMAC>::from_key_material(&k).unwrap().mac_nonce(&NONCE, MSG);
    let short = AES128Key::<GMAC<12>>::from_key_material(&k).unwrap();
    assert_eq!(short.mac_nonce(&NONCE, MSG)[..], full[..12]);
    assert!(short.verify(&NONCE, MSG, full[..12].try_into().unwrap()).is_ok());
}

/// Workers from one key are independent of each other and leave the key as it was.
#[test]
fn several_workers_from_one_key_are_independent_and_the_key_is_unchanged() {
    let key = AES256Key::<GMAC>::from_key_material(&material::<32>(0x55, KeyType::MACKey)).unwrap();
    let expected = key.mac_nonce(&NONCE, MSG);

    let mut a = key.create_generator_nonce(&NONCE);
    let mut b = key.create_generator_nonce(&NONCE);
    let mut v = key.create_verifier(&NONCE);
    a.do_update(&MSG[..10]);
    b.do_update(&MSG[..20]);
    v.do_update(&MSG[..30]);
    a.do_update(&MSG[10..]);
    v.do_update(&MSG[30..]);
    b.do_update(&MSG[20..]);
    assert_eq!(b.do_final(), expected);
    assert!(v.do_verify_final(&expected).is_ok());
    assert_eq!(a.do_final(), expected);
    assert_eq!(key.mac_nonce(&NONCE, MSG), expected);
}

/// Two draws from one RNG are two nonces, and so two tags.
#[test]
fn a_fresh_nonce_per_generator() {
    let key = AES128Key::<GMAC>::from_key_material(&material::<16>(0x66, KeyType::MACKey)).unwrap();
    let mut rng = FixedSeedRNG::new(core::array::from_fn::<u8, 64, _>(|i| i as u8));
    let (n1, g1) = key.create_generator(&mut rng).unwrap();
    let (n2, g2) = key.create_generator(&mut rng).unwrap();
    assert_ne!(n1, n2);
    assert_ne!(tag_of(g1, MSG), tag_of(g2, MSG));
}

/// A GMAC key is `MACKey` material: a cipher key is refused, and the same bytes tagged `MACKey`
/// are refused by the GCM key, so one key cannot be both.
#[test]
fn a_cipher_key_is_refused_and_a_mac_key_is_not_a_gcm_key() {
    let cipher_key = material::<16>(0x77, KeyType::SymmetricCipherKey);
    assert!(matches!(
        AES128Key::<GMAC>::from_key_material(&cipher_key),
        Err(SymmetricCipherError::KeyMaterialError(KeyMaterialError::InvalidKeyType(_)))
    ));
    let mac_key = material::<16>(0x77, KeyType::MACKey);
    assert!(matches!(
        AES128Key::<GCM>::from_key_material(&mac_key),
        Err(SymmetricCipherError::KeyMaterialError(KeyMaterialError::InvalidKeyType(_)))
    ));
    assert_eq!(AES128Key::<GMAC>::KEY_TYPE, KeyType::MACKey);
}

#[test]
fn a_key_below_its_own_strength_is_refused_at_construction() {
    let mut weak = material::<32>(0x88, KeyType::MACKey);
    weak.set_security_strength(SecurityStrength::_128bit).unwrap();
    assert!(matches!(
        AES256Key::<GMAC>::from_key_material(&weak),
        Err(SymmetricCipherError::KeyMaterialError(KeyMaterialError::SecurityStrength(_)))
    ));
}

#[test]
fn generate_draws_a_mac_key() {
    let mut rng = FixedSeedRNG::new([0x24u8; 32]);
    let key = AES256Key::<GMAC>::generate(&mut rng).unwrap();
    let tag = key.mac_nonce(&NONCE, MSG);
    assert!(key.verify(&NONCE, MSG, &tag).is_ok());
}

/// The sizes the docs quote: a GMAC key is a GCM key, and a worker is a `GCMWorker`.
#[test]
fn sizes() {
    use bouncycastle_symmetric::BlockCipherKey;
    use core::mem::size_of;
    // The mode's state and the key's strength, a byte padded to eight.
    type State = GCMKeyState<AES128Internal>;
    assert_eq!(size_of::<AES128Key<GMAC>>(), size_of::<State>() + 8);
    // The figures the docs quote are the bit-sliced engine's; the default engine is the `Hardware`
    // one on an AArch64 or x86-64 build with the `asm` feature.
    type K<P> = BlockCipherKey<P, GMAC>;
    // `H` to `H^8` (`H^16` on x86-64) and the CPU proof, kept by a GCM or GMAC key where GHASH
    // runs on the CPU's multiply.
    let powers = if cfg!(all(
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
    )) {
        // `H` to `H^16` on x86-64, for its sixteen-block AVX-512 groups.
        if cfg!(target_arch = "x86_64") { 264 } else { 136 }
    } else {
        0
    };
    assert_eq!(
        [
            size_of::<
                K<
                    bouncycastle_symmetric::aes::hazmat::AESInternal<
                        bouncycastle_symmetric::aes::AES128Params,
                        bouncycastle_symmetric::aes::hazmat::engine::Bitsliced<
                            bouncycastle_symmetric::aes::AES128Params,
                        >,
                    >,
                >,
            >(),
            size_of::<
                K<
                    bouncycastle_symmetric::aes::hazmat::AESInternal<
                        bouncycastle_symmetric::aes::AES192Params,
                        bouncycastle_symmetric::aes::hazmat::engine::Bitsliced<
                            bouncycastle_symmetric::aes::AES192Params,
                        >,
                    >,
                >,
            >(),
            size_of::<
                K<
                    bouncycastle_symmetric::aes::hazmat::AESInternal<
                        bouncycastle_symmetric::aes::AES256Params,
                        bouncycastle_symmetric::aes::hazmat::engine::Bitsliced<
                            bouncycastle_symmetric::aes::AES256Params,
                        >,
                    >,
                >,
            >(),
        ],
        [200 + powers, 232 + powers, 264 + powers]
    );
    assert_eq!(size_of::<AES128Key<GMAC>>(), size_of::<AES128Key<GCM>>());
    assert_eq!(size_of::<AES_GMAC_128<'_, Encrypting>>(), size_of::<AES_GCM_128<'_, Encrypting>>());
    assert_eq!(
        size_of::<AES_GMAC_192<'_, Decrypting>>(),
        size_of::<GMACWorker<'_, AES192Internal, Decrypting, 16>>()
    );
}
