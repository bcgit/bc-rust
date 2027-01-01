//! [`InverseCipher`], the permutation adapter under [`KW_INV`] and [`KWP_INV`]: every method is
//! the wrapped permutation's opposite-direction one, batched methods included, and everything
//! else -- name, strength, the decrypt-only policy -- is the wrapped permutation's. Driven by the
//! toys, whose two directions are different functions; the known answers for the key-wrap modes
//! over AES are in `crypto/symmetric/tests/aes/aes_kw_inv_cavp_tests.rs`.

use super::common;

use bouncycastle_core::hazmat::{BlockPermutation, KeyExpansion, KeyUnwrapMode, KeyWrapMode, Mode};
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::symmetric_key::{FromKeyMaterial, KeyUnwrappingKey, KeyWrappingKey};
use bouncycastle_core::traits::{Algorithm, KeyUnwrapper, KeyWrapper};
use bouncycastle_symmetric::BlockCipherKey;
use bouncycastle_symmetric::modes::hazmat::inverse_cipher::InverseCipher;
use bouncycastle_symmetric::modes::{
    KW, KW_INV, KWInvNames, KWNames, KWP, KWP_INV, KWPWorker, KWWorker,
};
use bouncycastle_symmetric::tdes::hazmat::TDES2Internal;
use bouncycastle_symmetric::{Decrypting, Encrypting};
use common::{SwappedFourToy, SwappedPairToy, TOY_LEN, Toy, toy_key};

/// Distinct blocks, so a swapped or misordered result shows.
fn blocks<const N: usize>() -> [[u8; TOY_LEN]; N] {
    core::array::from_fn(|i| core::array::from_fn(|j| (16 * i + j) as u8))
}

/// Each of the six methods of `InverseCipher<P>` gives what `P`'s opposite method gives.
fn swaps_every_method<P: BlockPermutation<TOY_LEN> + KeyExpansion<TOY_LEN> + Clone>() {
    let p = P::new(&toy_key()).unwrap();
    let inv = InverseCipher::new(p.clone());

    let [mut a] = blocks::<1>();
    let [mut b] = blocks::<1>();
    inv.encrypt_block(&mut a);
    p.decrypt_block(&mut b);
    assert_eq!(a, b, "encrypt_block");
    inv.decrypt_block(&mut a);
    p.encrypt_block(&mut b);
    assert_eq!(a, b, "decrypt_block");
    assert_eq!(a, blocks::<1>()[0], "the two directions are inverses");

    let (mut a, mut b) = (blocks::<2>(), blocks::<2>());
    inv.encrypt_2blocks(&mut a);
    p.decrypt_2blocks(&mut b);
    assert_eq!(a, b, "encrypt_2blocks");
    inv.decrypt_2blocks(&mut a);
    p.encrypt_2blocks(&mut b);
    assert_eq!(a, b, "decrypt_2blocks");

    let (mut a, mut b) = (blocks::<4>(), blocks::<4>());
    inv.encrypt_4blocks(&mut a);
    p.decrypt_4blocks(&mut b);
    assert_eq!(a, b, "encrypt_4blocks");
    inv.decrypt_4blocks(&mut a);
    p.encrypt_4blocks(&mut b);
    assert_eq!(a, b, "decrypt_4blocks");
}

/// Over `Toy`, and over the toys whose pair and four-block methods differ from their single-block
/// ones, so that a batched method forwarding to the single-block path (or to the wrong batch
/// width) fails.
#[test]
fn every_method_is_the_permutations_opposite() {
    swaps_every_method::<Toy>();
    swaps_every_method::<SwappedPairToy>();
    swaps_every_method::<SwappedFourToy>();

    // And it is a swap, not the identity: the toy's directions differ.
    let p = Toy::new(&toy_key()).unwrap();
    let [mut a] = blocks::<1>();
    let [mut b] = blocks::<1>();
    InverseCipher::new(p.clone()).encrypt_block(&mut a);
    p.encrypt_block(&mut b);
    assert_ne!(a, b);
}

#[test]
fn name_and_strength_are_the_permutations() {
    assert_eq!(<InverseCipher<Toy> as Algorithm>::ALG_NAME, Toy::ALG_NAME);
    assert_eq!(
        <InverseCipher<Toy> as Algorithm>::MAX_SECURITY_STRENGTH,
        Toy::MAX_SECURITY_STRENGTH
    );
}

// The decrypt-only policy is the permutation's: off for the toy, and for two-key TDEA, which
// decrypts only, swapping its directions must not lift it.
const _: () = assert!(!<InverseCipher<Toy> as BlockPermutation<TOY_LEN>>::DECRYPT_ONLY);
const _: () = assert!(<InverseCipher<TDES2Internal> as BlockPermutation<8>>::DECRYPT_ONLY);

/// The adapter's key-wrap names are the permutation's inverse-cipher ones.
#[test]
fn the_key_wrap_names_are_the_inverse_ones() {
    type I = InverseCipher<Toy>;
    assert_eq!((I::KW_ALG_NAME, I::KWP_ALG_NAME), (Toy::KW_INV_ALG_NAME, Toy::KWP_INV_ALG_NAME));
}

/// The keys and workers report the inverse-cipher names, different from the forward ones.
#[test]
fn the_keys_and_workers_report_the_inverse_names() {
    assert_eq!(BlockCipherKey::<Toy, KW_INV>::ALG_NAME, Toy::KW_INV_ALG_NAME);
    assert_eq!(BlockCipherKey::<Toy, KWP_INV>::ALG_NAME, Toy::KWP_INV_ALG_NAME);
    assert_eq!(KWWorker::<'_, InverseCipher<Toy>, Encrypting>::ALG_NAME, Toy::KW_INV_ALG_NAME);
    assert_eq!(KWWorker::<'_, InverseCipher<Toy>, Decrypting>::ALG_NAME, Toy::KW_INV_ALG_NAME);
    assert_eq!(KWPWorker::<'_, InverseCipher<Toy>, Encrypting>::ALG_NAME, Toy::KWP_INV_ALG_NAME);
    assert_eq!(KWPWorker::<'_, InverseCipher<Toy>, Decrypting>::ALG_NAME, Toy::KWP_INV_ALG_NAME);
    assert_ne!(Toy::KW_INV_ALG_NAME, Toy::KW_ALG_NAME);
    assert_ne!(Toy::KWP_INV_ALG_NAME, Toy::KWP_ALG_NAME);
}

/// The key's one-shots and the workers of the mode's own route agree, for both inverse modes;
/// the result differs from the forward mode's and does not unwrap under it.
#[test]
fn the_key_and_the_mode_route_agree() {
    let data = [0x5Au8; 32];
    let to_wrap =
        KeyMaterial::<64>::from_bytes_as_type(&data, KeyType::SymmetricCipherKey).unwrap();

    let key = BlockCipherKey::<Toy, KW_INV>::from_key_material(&toy_key()).unwrap();
    let state =
        <KW_INV as Mode<Toy>>::key_state(Toy::new(&toy_key()).unwrap(), Toy::MAX_SECURITY_STRENGTH);
    let from_key: [u8; 40] = key.wrap_key(&to_wrap).unwrap();
    let from_worker: [u8; 40] =
        <KW_INV as KeyWrapMode<Toy, TOY_LEN>>::wrap_init(&state).wrap_key(&data).unwrap();
    assert_eq!(from_key, from_worker);
    let unwrapper = <KW_INV as KeyUnwrapMode<Toy, TOY_LEN>>::unwrap_init(&state);
    assert_eq!(*unwrapper.unwrap_key::<32, 40>(&from_key).unwrap(), data);
    let forward = BlockCipherKey::<Toy, KW>::from_key_material(&toy_key()).unwrap();
    let forward_ct: [u8; 40] = forward.wrap_key(&to_wrap).unwrap();
    assert_ne!(forward_ct, from_key);
    assert!(forward.unwrap_key::<32, 40>(&from_key).is_err());

    let key = BlockCipherKey::<Toy, KWP_INV>::from_key_material(&toy_key()).unwrap();
    let state = <KWP_INV as Mode<Toy>>::key_state(
        Toy::new(&toy_key()).unwrap(),
        Toy::MAX_SECURITY_STRENGTH,
    );
    let from_key: [u8; 40] = key.wrap_key(&to_wrap).unwrap();
    let from_worker: [u8; 40] =
        <KWP_INV as KeyWrapMode<Toy, TOY_LEN>>::wrap_init(&state).wrap_key(&data).unwrap();
    assert_eq!(from_key, from_worker);
    let unwrapper = <KWP_INV as KeyUnwrapMode<Toy, TOY_LEN>>::unwrap_init(&state);
    assert_eq!(*unwrapper.unwrap_key::<32, 40>(&from_key).unwrap(), data);
    let forward = BlockCipherKey::<Toy, KWP>::from_key_material(&toy_key()).unwrap();
    let forward_ct: [u8; 40] = forward.wrap_key(&to_wrap).unwrap();
    assert_ne!(forward_ct, from_key);
    assert!(forward.unwrap_key::<32, 40>(&from_key).is_err());
}

/// An independent check that `CIPH_K` is the permutation's inverse cipher: in KWP's single-block
/// case (SP 800-38F Algorithm 5 step 5) the ciphertext is one `CIPH_K` call on
/// `ICV2 || [len]32 || padded data`, so under `KWP_INV` it is `P`'s *decryption* of that block.
#[test]
fn kwp_inv_single_block_is_ciph_k_with_the_inverse_cipher() {
    let data = [0xA1u8, 0xB2, 0xC3];
    let key = BlockCipherKey::<Toy, KWP_INV>::from_key_material(&toy_key()).unwrap();
    let to_wrap =
        KeyMaterial::<64>::from_bytes_as_type(&data, KeyType::SymmetricCipherKey).unwrap();
    let wrapped: [u8; 16] = key.wrap_key(&to_wrap).unwrap();

    // ICV2 || [3]32 || data || five zero bytes of padding (SP 800-38F Algorithm 5 steps 1-4).
    let mut expected = [0u8; 16];
    expected[..4].copy_from_slice(&[0xA6, 0x59, 0x59, 0xA6]);
    expected[4..8].copy_from_slice(&3u32.to_be_bytes());
    expected[8..11].copy_from_slice(&data);
    Toy::new(&toy_key()).unwrap().decrypt_block(&mut expected);
    assert_eq!(wrapped, expected);
}
