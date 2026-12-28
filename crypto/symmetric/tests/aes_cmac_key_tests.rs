//! `AES*Key<CMAC>`: the key object holding the subkeys, and the workers it hands out producing
//! exactly what the mode's own route produces over a `CMACKeyState` built from the same bytes.

use bouncycastle_core::errors::{KeyMaterialError, SymmetricCipherError};
use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::hazmat::{KeyExpansion, MACMode, Mode};
use bouncycastle_core::hex;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::symmetric_key::{FromKeyMaterial, MACGenerationKey, MACVerificationKey};
use bouncycastle_core::traits::Algorithm;
use bouncycastle_core::traits::{MACGenerator, MACVerifier};
use bouncycastle_symmetric::Encrypting;
use bouncycastle_symmetric::aes::hazmat::{AES128Internal, AES192Internal, AES256Internal};
use bouncycastle_symmetric::aes::{
    AES_CMAC_128, AES_CMAC_192, AES_CMAC_256, AES128Key, AES192Key, AES256Key,
};
use bouncycastle_symmetric::modes::{CMAC, CMACKeyState};

fn mac_key<const N: usize>(fill: u8) -> KeyMaterial<N> {
    KeyMaterial::<N>::from_bytes_as_type(&[fill; N], KeyType::MACKey).expect("a MAC key")
}

/// The same bytes as [`mac_key`] tagged as the permutation itself takes them, for the bare key
/// state the key object is compared against.
fn cipher_key<const N: usize>(fill: u8) -> KeyMaterial<N> {
    KeyMaterial::<N>::from_bytes_as_type(&[fill; N], KeyType::SymmetricCipherKey)
        .expect("a cipher key")
}

const MSG: &[u8] = b"The quick brown fox jumps over the lazy dog";

/// The tag a generator gives over `msg`.
fn tag_of<const N: usize>(mut generator: impl MACGenerator<N>, msg: &[u8]) -> [u8; N] {
    generator.do_update(msg);
    generator.do_final()
}

/// NIST CSRC AES_CMAC.pdf Example #3 (Mlen = 20), AES-128: the key object reproduces a published
/// answer, so the retagged copy it hands the permutation is the right key.
#[test]
fn the_key_object_gives_the_csrc_answer() {
    let material = KeyMaterial::<16>::from_bytes_as_type(
        &hex::decode("2b7e151628aed2a6abf7158809cf4f3c").unwrap(),
        KeyType::MACKey,
    )
    .unwrap();
    let msg = hex::decode("6bc1bee22e409f96e93d7e117393172aae2d8a57").unwrap();
    let key = AES128Key::<CMAC>::from_key_material(&material).unwrap();
    assert_eq!(key.mac(&msg)[..], hex::decode("7d85449ea6ea19c823a7bf78837dfade").unwrap()[..]);
}

#[test]
fn the_key_and_the_bare_key_state_agree_at_every_key_length() {
    let state_16 = <CMAC as Mode<AES128Internal>>::key_state(
        AES128Internal::new(&cipher_key::<16>(0x0b)).unwrap(),
        AES128Internal::MAX_SECURITY_STRENGTH,
    );
    let state_24 = <CMAC as Mode<AES192Internal>>::key_state(
        AES192Internal::new(&cipher_key::<24>(0x0c)).unwrap(),
        AES192Internal::MAX_SECURITY_STRENGTH,
    );
    let state_32 = <CMAC as Mode<AES256Internal>>::key_state(
        AES256Internal::new(&cipher_key::<32>(0x0d)).unwrap(),
        AES256Internal::MAX_SECURITY_STRENGTH,
    );
    for len in [0usize, 1, 15, 16, 17, 43] {
        let msg = &MSG[..len];
        assert_eq!(
            AES128Key::<CMAC>::from_key_material(&mac_key::<16>(0x0b)).unwrap().mac(msg),
            tag_of(<CMAC as MACMode<AES128Internal, 16>>::generate_init(&state_16), msg)
        );
        assert_eq!(
            AES192Key::<CMAC>::from_key_material(&mac_key::<24>(0x0c)).unwrap().mac(msg),
            tag_of(<CMAC as MACMode<AES192Internal, 16>>::generate_init(&state_24), msg)
        );
        assert_eq!(
            AES256Key::<CMAC>::from_key_material(&mac_key::<32>(0x0d)).unwrap().mac(msg),
            tag_of(<CMAC as MACMode<AES256Internal, 16>>::generate_init(&state_32), msg)
        );
    }
}

#[test]
fn several_workers_from_one_key_are_independent_and_the_key_is_unchanged() {
    let key = AES128Key::<CMAC>::from_key_material(&mac_key::<16>(0x0b)).unwrap();
    let before = key.mac(MSG);

    let mut a = key.create_generator();
    let mut b = key.create_generator();
    a.do_update(b"message one");
    b.do_update(b"message two");
    let mut tag_b = [0u8; 16];
    let nb = b.do_final_out(&mut tag_b); // finished in the other order
    let mut tag_a = [0u8; 16];
    let na = a.do_final_out(&mut tag_a);
    assert_eq!((na, nb), (16, 16));
    assert_ne!(tag_a, tag_b);
    assert_eq!(tag_a[..], key.mac(b"message one")[..]);
    assert_eq!(tag_b[..], key.mac(b"message two")[..]);

    let mut v = key.create_verifier();
    v.do_update(MSG);
    assert!(v.do_verify_final(&before).is_ok());
    assert!(key.verify(MSG, &before).is_ok());
    assert!(key.verify(b"not the message", &before).is_err());
    assert_eq!(key.mac(MSG), before);
}

#[test]
fn a_cipher_key_is_refused_at_construction() {
    let cipher_key =
        KeyMaterial::<16>::from_bytes_as_type(&[0x0b; 16], KeyType::SymmetricCipherKey).unwrap();
    match AES128Key::<CMAC>::from_key_material(&cipher_key) {
        Err(SymmetricCipherError::KeyMaterialError(KeyMaterialError::InvalidKeyType(_))) => {}
        other => panic!("expected InvalidKeyType, got {:?}", other.err()),
    }
    // And a MAC key is refused by a cipher mode, the other way round.
    match AES128Key::<bouncycastle_symmetric::modes::GCM>::from_key_material(&mac_key::<16>(0x0b)) {
        Err(SymmetricCipherError::KeyMaterialError(KeyMaterialError::InvalidKeyType(_))) => {}
        other => panic!("expected InvalidKeyType, got {:?}", other.err()),
    }
}

#[test]
fn a_key_below_its_own_strength_is_refused_at_construction() {
    let mut weak = mac_key::<32>(0x0d);
    weak.set_security_strength(SecurityStrength::_128bit).unwrap();
    match AES256Key::<CMAC>::from_key_material(&weak) {
        Err(SymmetricCipherError::KeyMaterialError(KeyMaterialError::SecurityStrength(_))) => {}
        other => panic!("expected SecurityStrength, got {:?}", other.err()),
    }
}

#[test]
fn generate_draws_a_mac_key() {
    let mut rng = FixedSeedRNG::new([0x24u8; 32]);
    let key = AES256Key::<CMAC>::generate(&mut rng).unwrap();
    let tag = key.mac(MSG);
    assert!(key.verify(MSG, &tag).is_ok());
    assert_eq!(AES128Key::<CMAC>::KEY_TYPE, KeyType::MACKey);
}

/// The sizes the docs quote.
#[test]
fn sizes() {
    use bouncycastle_symmetric::BlockCipherKey;
    use core::mem::size_of;
    // The mode's state and the key's strength, a byte padded to eight.
    type State = CMACKeyState<bouncycastle_symmetric::aes::hazmat::AES128Internal, 16>;
    assert_eq!(size_of::<AES128Key<CMAC>>(), size_of::<State>() + 8);
    // The figures the docs quote are the bit-sliced engine's; the default engine is the `Hardware`
    // one on an AArch64 or x86-64 build with the `asm` feature.
    type K<P> = BlockCipherKey<P, CMAC>;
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
        [216, 248, 280]
    );
    assert_eq!(
        [
            size_of::<AES_CMAC_128<Encrypting>>(),
            size_of::<AES_CMAC_192<Encrypting>>(),
            size_of::<AES_CMAC_256<Encrypting>>()
        ],
        [48, 48, 48]
    );
}

/// Equality follows the material through the CMAC state, subkeys included: the same bytes
/// compare equal, as does a clone, and different bytes do not.
#[test]
fn cmac_keys_compare_equal_exactly_when_their_material_does() {
    let key = AES128Key::<CMAC>::from_key_material(&mac_key::<16>(0x2b)).unwrap();
    assert!(key == key.clone());
    assert!(key == AES128Key::<CMAC>::from_key_material(&mac_key::<16>(0x2b)).unwrap());
    assert!(key != AES128Key::<CMAC>::from_key_material(&mac_key::<16>(0x2c)).unwrap());
}
