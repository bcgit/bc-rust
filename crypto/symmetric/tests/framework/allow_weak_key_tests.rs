//! `FromKeyMaterial::from_key_material_allow_weak`: a key built from material that claims less
//! than its length is the key the same bytes give at full strength, operating at the strength
//! the material claims, and every key check but the strength's still holds.

use bouncycastle_core::errors::{KeyMaterialError, SymmetricCipherError};
use bouncycastle_core::hazmat::{BlockIVEncryptionKey, do_hazardous_operations};
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::symmetric_key::{
    AEADInPlaceEncryptionKey, FromKeyMaterial, KeyWrappingKey, MACGenerationKey,
};
use bouncycastle_symmetric::aes::{AES128Key, AES192Key, AES256Key, XTS_AES_256_Key};
use bouncycastle_symmetric::ascon::AsconAEAD128Key;
use bouncycastle_symmetric::chacha20_poly1305_aead::ChaCha20Poly1305Key;
use bouncycastle_symmetric::modes::{Blocks, CBC, CMAC, GCM, GCM_SIV, KW};
use bouncycastle_symmetric::tdes::TDES3Key;

/// Distinct bytes, and as a TDEA bundle three distinct components, none of them weak.
fn bytes<const N: usize>() -> [u8; N] {
    core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(1))
}

/// The key `K` from `bytes` at full strength, where it reports `max`, and from the same bytes
/// labelled 112 bits and no strength at all, where it reports what the material claims and
/// `use_key` gives what the full-strength key gives.
fn same_key<const N: usize, K, Out>(max: SecurityStrength, use_key: impl Fn(&K) -> Out)
where
    K: FromKeyMaterial<N>,
    Out: PartialEq + core::fmt::Debug,
{
    let full = KeyMaterial::<N>::from_bytes_as_type(&bytes::<N>(), K::KEY_TYPE).unwrap();
    assert!(full.security_strength() >= max);
    let from_full = K::from_key_material(&full).unwrap();
    assert_eq!(from_full.security_strength(), max);
    assert_eq!(K::from_key_material_allow_weak(&full).unwrap().security_strength(), max);

    for claimed in [SecurityStrength::_112bit, SecurityStrength::None] {
        // Lowering a claim needs no hazardous-operations window.
        let mut weak = full.clone();
        weak.set_security_strength(claimed).unwrap();

        assert_eq!(K::from_key_material(&weak).is_err(), claimed < max);
        let from_weak = K::from_key_material_allow_weak(&weak).unwrap();
        assert_eq!(from_weak.security_strength(), SecurityStrength::weaker_of(claimed, max));
        assert_eq!(use_key(&from_weak), use_key(&from_full));
        // The caller's material keeps the strength it came with.
        assert_eq!(weak.security_strength(), claimed);
    }
}

fn seal<const N: usize, const NONCE_LEN: usize, K>(key: &K) -> ([u8; 32], [u8; 16])
where
    K: AEADInPlaceEncryptionKey<N, NONCE_LEN, 16>,
{
    let mut message = *b"the same key, whatever it claims";
    let (_, tag) =
        key.encrypt_detached_inplace_nonce(&[9; NONCE_LEN], b"aad", &mut message).unwrap();
    (message, tag)
}

#[test]
fn a_weak_aes_256_gcm_key_is_the_same_key() {
    same_key::<32, AES256Key<GCM>, _>(SecurityStrength::_256bit, seal::<32, 12, _>);
}

#[test]
fn a_weak_aes_256_gcm_siv_key_is_the_same_key() {
    same_key::<32, AES256Key<GCM_SIV>, _>(SecurityStrength::_256bit, seal::<32, 12, _>);
}

#[test]
fn a_weak_chacha20_poly1305_key_is_the_same_key() {
    same_key::<32, ChaCha20Poly1305Key, _>(SecurityStrength::_256bit, seal::<32, 12, _>);
}

#[test]
fn a_weak_ascon_aead128_key_is_the_same_key() {
    same_key::<16, AsconAEAD128Key, _>(SecurityStrength::_128bit, seal::<16, 16, _>);
}

#[test]
fn a_weak_aes_128_cmac_key_is_the_same_key() {
    same_key::<16, AES128Key<CMAC>, _>(SecurityStrength::_128bit, |key| key.mac(b"message"));
}

#[test]
fn a_weak_aes_192_kw_key_is_the_same_key() {
    let wrapped = KeyMaterial::<16>::from_bytes_as_type(&[0x5A; 16], KeyType::SymmetricCipherKey);
    let wrapped = wrapped.unwrap();
    same_key::<24, AES192Key<KW>, _>(SecurityStrength::_192bit, |key| {
        key.wrap_key::<24>(&wrapped).unwrap()
    });
}

#[test]
fn a_weak_tdes3_key_is_the_same_key() {
    // Three-key TDEA claims 112 bits, so only the material of no strength is weak for it.
    same_key::<24, TDES3Key<CBC<Blocks>>, _>(SecurityStrength::_112bit, |key| {
        let mut blocks = [0x33u8; 16];
        key.encrypt_inplace_iv(&[7; 8], &mut blocks).unwrap();
        blocks
    });
}

#[test]
fn a_weak_xts_aes_256_key_is_the_same_key() {
    same_key::<64, XTS_AES_256_Key, _>(SecurityStrength::_256bit, |key| {
        let mut data_unit = [0x33u8; 40];
        key.encrypt_inplace(&[7; 16], &mut data_unit).unwrap();
        data_unit
    });
}

/// An all-zero key that keeps its type, as one made inside a hazardous-operations window does,
/// is a key to the weak form as it is to the strict one, at whatever strength it claims.
fn a_typed_all_zero_key_is_taken<const N: usize, K, Out>(use_key: impl Fn(&K) -> Out)
where
    K: FromKeyMaterial<N>,
    Out: PartialEq + core::fmt::Debug,
{
    let mut zeros = KeyMaterial::<N>::new();
    do_hazardous_operations(&mut zeros, |zeros| {
        zeros.set_bytes_as_type(&[0u8; N], K::KEY_TYPE)?;
        zeros.set_security_strength(SecurityStrength::from_bytes(N))
    })
    .unwrap();
    assert_eq!(zeros.key_type(), K::KEY_TYPE);
    let strict = K::from_key_material(&zeros).unwrap();
    assert_eq!(use_key(&K::from_key_material_allow_weak(&zeros).unwrap()), use_key(&strict));

    zeros.set_security_strength(SecurityStrength::None).unwrap();
    assert_eq!(zeros.key_type(), K::KEY_TYPE);
    let weak = K::from_key_material_allow_weak(&zeros).unwrap();
    assert_eq!(weak.security_strength(), SecurityStrength::None);
    assert_eq!(use_key(&weak), use_key(&strict));
}

#[test]
fn a_typed_all_zero_cipher_key_is_taken() {
    a_typed_all_zero_key_is_taken::<32, AES256Key<GCM>, _>(seal::<32, 12, _>);
}

#[test]
fn a_typed_all_zero_mac_mode_key_is_taken() {
    a_typed_all_zero_key_is_taken::<16, AES128Key<CMAC>, _>(|key| key.mac(b"message"));
}

/// `bytes` as a cipher key claiming no strength.
fn of_no_strength<const N: usize>(bytes: &[u8; N]) -> KeyMaterial<N> {
    let mut key = KeyMaterial::<N>::from_bytes_as_type(bytes, KeyType::SymmetricCipherKey).unwrap();
    key.set_security_strength(SecurityStrength::None).unwrap();
    key
}

/// "Weak" in the constructor's name is the strength of the material: the weak, semi-weak and
/// repeated DEA keys of SP 800-67r2 Sec 3.1 and 3.3.2 are refused as they are without it.
#[test]
fn tdes_still_refuses_weak_dea_keys_and_repeated_components() {
    let good = bytes::<24>();
    let with = |position: usize, component: u64| {
        let mut bundle = good;
        bundle[8 * position..8 * position + 8].copy_from_slice(&component.to_be_bytes());
        bundle
    };
    let mut repeated = good;
    repeated.copy_within(0..8, 8);
    let mut two_key = good;
    two_key.copy_within(0..8, 16);

    for bundle in [
        with(0, 0x0101010101010101), // weak
        with(1, 0xFEFEFEFEFEFEFEFE), // weak
        with(2, 0x01FE01FE01FE01FE), // semi-weak
        repeated,                    // Key1 = Key2
        two_key,                     // Key1 = Key3
    ] {
        for key in [
            KeyMaterial::<24>::from_bytes_as_type(&bundle, KeyType::SymmetricCipherKey).unwrap(),
            of_no_strength(&bundle),
        ] {
            assert!(matches!(
                TDES3Key::<CBC<Blocks>>::from_key_material_allow_weak(&key),
                Err(SymmetricCipherError::KeyMaterialError(KeyMaterialError::WeakKey(_)))
            ));
        }
    }
    assert!(TDES3Key::<CBC<Blocks>>::from_key_material_allow_weak(&of_no_strength(&good)).is_ok());
}

/// The checks that are the XTS key's own hold in the weak form: `Key_1 != Key_2`
/// (FIPS 140-3 IG C.I), and neither half all zeros.
#[test]
fn xts_still_refuses_equal_halves_and_an_all_zero_half() {
    let good = bytes::<64>();
    assert!(XTS_AES_256_Key::from_key_material_allow_weak(&of_no_strength(&good)).is_ok());

    let mut equal_halves = good;
    equal_halves.copy_within(0..32, 32);
    assert!(matches!(
        XTS_AES_256_Key::from_key_material_allow_weak(&of_no_strength(&equal_halves)),
        Err(SymmetricCipherError::KeyMaterialError(KeyMaterialError::GenericError(_)))
    ));

    for zeroed in [0..32, 32..64] {
        let mut zero_half = good;
        zero_half[zeroed].fill(0);
        assert!(matches!(
            XTS_AES_256_Key::from_key_material_allow_weak(&of_no_strength(&zero_half)),
            Err(SymmetricCipherError::KeyMaterialError(KeyMaterialError::InvalidKeyType(_)))
        ));
    }
}
