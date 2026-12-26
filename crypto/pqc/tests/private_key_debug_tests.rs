//! What `Debug` shows of the ML-KEM, ML-DSA, SLH-DSA and FrodoKEM private keys: the key's type
//! with its parameter set and an identifier of its public key, here an XOR fold to 20 bytes of
//! the hash of the public key that the key holds (`H(ek)`, `tr`, PK.root, `pkh`), and `no key`
//! for a key never filled. The standard and low-memory forms of one key show the same identifier. The framework's key suites hold every
//! key type to showing nothing of the private key. `Display` on each of them is the same text.
//!
//! And of the ML-KEM, ML-DSA and FrodoKEM public keys: the type with its parameter set and the
//! XOR fold to 20 bytes of the key's encoding, for which no hash is run.

use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::traits::{KeyPairFromSeed, PublicKey, XOF, XOFSqueezer};
use bouncycastle_digest::sha3::SHAKE256;
use bouncycastle_pqc::slhdsa::{self, SLHDSATrait};
use bouncycastle_pqc::{
    frodokem, frodokem_lowmemory, mldsa, mldsa_lowmemory, mlkem, mlkem_lowmemory,
};
use bouncycastle_rng::HashDRBG_SHA512;

/// The identifier: the XOR of bytes `0..=i` of the hash of the public key, XORed into byte
/// `i mod 20`.
fn id(pk_hash: &[u8]) -> String {
    let mut id = [0u8; 20];
    let mut running = 0u8;
    for (i, byte) in pk_hash.iter().enumerate() {
        running ^= byte;
        id[i % 20] ^= running;
    }
    id.iter().map(|b| format!("{b:02x}")).collect()
}

/// A public key's identifier: the XOR fold of its encoding.
fn public_id(encoding: &[u8]) -> String {
    let id = bouncycastle_core::key_id::public_key_id(encoding);
    id.iter().map(|b| format!("{b:02x}")).collect()
}

fn seed<const N: usize>() -> KeyMaterial<N> {
    KeyMaterial::<N>::from_rng_as_type(&mut HashDRBG_SHA512::new_from_os(), N, KeyType::Seed)
        .unwrap()
}

#[test]
fn mlkem_keys_show_the_folded_public_key_hash() {
    let seed = seed::<64>();
    let (_, full) = mlkem::MLKEM768PrivateKey::from_seed(&seed).unwrap();
    let (_, low) = mlkem_lowmemory::MLKEM768SeedPrivateKey::from_seed(&seed).unwrap();

    let expected = id(mlkem::MLKEMPrivateKeyTrait::pk_hash(&full));
    assert_eq!(format!("{full:?}"), format!("MLKEMPrivateKey<ML-KEM-768>({expected})"));
    // The seed key of the same pair holds the same hash.
    assert_eq!(expected, id(mlkem_lowmemory::MLKEMPrivateKeyTrait::pk_hash(&low)));
    assert_eq!(format!("{low:?}"), format!("MLKEMSeedPrivateKey<ML-KEM-768>({expected})"));

    // The expanded forms show the key they were made from.
    let expanded = mlkem::MLKEM768PrivateKeyExpanded::from(&full);
    assert_eq!(format!("{expanded:?}"), format!("MLKEMPrivateKeyExpanded<ML-KEM-768>({expected})"));
    let expanded = mlkem_lowmemory::MLKEM768SeedPrivateKeyExpanded::from(&low);
    assert_eq!(
        format!("{expanded:?}"),
        format!("MLKEMSeedPrivateKeyExpanded<ML-KEM-768>({expected})")
    );
}

#[test]
fn mlkem_public_keys_show_the_fold_of_their_encoding() {
    let seed = seed::<64>();
    let (pk, _) = mlkem::MLKEM768PrivateKey::from_seed(&seed).unwrap();
    let (low, _) = mlkem_lowmemory::MLKEM768SeedPrivateKey::from_seed(&seed).unwrap();
    let encoded: [u8; 1184] = pk.encode();
    let expected = public_id(&encoded);

    assert_eq!(format!("{pk:?}"), format!("MLKEMPublicKey<ML-KEM-768>({expected})"));
    assert_eq!(format!("{pk}"), format!("{pk:?}"));
    // The low-memory module's key of the same pair is the same public key.
    assert_eq!(format!("{low:?}"), format!("{pk:?}"));
    assert_eq!(format!("{low}"), format!("{pk:?}"));
    let expanded = mlkem::MLKEM768PublicKeyExpanded::from(&pk);
    assert_eq!(format!("{expanded:?}"), format!("MLKEMPublicKeyExpanded<ML-KEM-768>({expected})"));
    assert_eq!(format!("{expanded}"), format!("{expanded:?}"));

    // Another key has another identifier.
    let (other, _) = mlkem::MLKEM768PrivateKey::from_seed(&self::seed::<64>()).unwrap();
    assert_ne!(format!("{other:?}"), format!("{pk:?}"));
}

#[test]
fn mldsa_keys_show_the_folded_tr() {
    let seed = seed::<32>();
    let (_, full) = mldsa::MLDSA65PrivateKey::from_seed(&seed).unwrap();
    let (_, low) = mldsa_lowmemory::MLDSA65SeedPrivateKey::from_seed(&seed).unwrap();

    let expected = id(mldsa::MLDSAPrivateKeyTrait::tr(&full));
    assert_eq!(format!("{full:?}"), format!("MLDSAPrivateKey<ML-DSA-65>({expected})"));
    assert_eq!(expected, id(mldsa_lowmemory::MLDSAPrivateKeyTrait::tr(&low)));
    assert_eq!(format!("{low:?}"), format!("MLDSASeedPrivateKey<ML-DSA-65>({expected})"));

    let expanded = mldsa::MLDSA65PrivateKeyExpanded::from(&full);
    assert_eq!(format!("{expanded:?}"), format!("MLDSAPrivateKeyExpanded<ML-DSA-65>({expected})"));
}

#[test]
fn mldsa_public_keys_show_the_fold_of_their_encoding() {
    let seed = seed::<32>();
    let (pk, sk) = mldsa::MLDSA65PrivateKey::from_seed(&seed).unwrap();
    let (low, _) = mldsa_lowmemory::MLDSA65SeedPrivateKey::from_seed(&seed).unwrap();
    let encoded: [u8; 1952] = pk.encode();
    let expected = public_id(&encoded);

    assert_eq!(format!("{pk:?}"), format!("MLDSAPublicKey<ML-DSA-65>({expected})"));
    assert_eq!(format!("{pk}"), format!("{pk:?}"));
    // The low-memory module's key of the same pair is the same public key.
    assert_eq!(format!("{low:?}"), format!("{pk:?}"));
    assert_eq!(format!("{low}"), format!("{pk:?}"));
    let expanded = mldsa::MLDSA65PublicKeyExpanded::from(&pk);
    assert_eq!(format!("{expanded:?}"), format!("MLDSAPublicKeyExpanded<ML-DSA-65>({expected})"));
    assert_eq!(format!("{expanded}"), format!("{expanded:?}"));

    // It is not the private key's identifier, which is folded from `tr`.
    assert_ne!(expected, id(mldsa::MLDSAPrivateKeyTrait::tr(&sk)));
    // Another key has another identifier.
    let (other, _) = mldsa::MLDSA65PrivateKey::from_seed(&self::seed::<32>()).unwrap();
    assert_ne!(format!("{other:?}"), format!("{pk:?}"));
}

#[test]
fn a_key_never_filled_shows_no_key() {
    assert_eq!(
        format!("{:?}", mlkem::MLKEM768PrivateKey::zeroized()),
        "MLKEMPrivateKey<ML-KEM-768>(no key)"
    );
    assert_eq!(
        format!("{:?}", mlkem_lowmemory::MLKEM768SeedPrivateKey::zeroized()),
        "MLKEMSeedPrivateKey<ML-KEM-768>(no key)"
    );
    assert_eq!(
        format!("{:?}", mldsa::MLDSA65PrivateKey::zeroized()),
        "MLDSAPrivateKey<ML-DSA-65>(no key)"
    );
    assert_eq!(
        format!("{:?}", mldsa_lowmemory::MLDSA65SeedPrivateKey::zeroized()),
        "MLDSASeedPrivateKey<ML-DSA-65>(no key)"
    );

    // An expanded form of one shows the same.
    let unfilled = mlkem::MLKEM768PrivateKey::zeroized();
    assert_eq!(
        format!("{:?}", mlkem::MLKEM768PrivateKeyExpanded::from(&unfilled)),
        "MLKEMPrivateKeyExpanded<ML-KEM-768>(no key)"
    );
    let unfilled = mlkem_lowmemory::MLKEM768SeedPrivateKey::zeroized();
    assert_eq!(
        format!("{:?}", mlkem_lowmemory::MLKEM768SeedPrivateKeyExpanded::from(&unfilled)),
        "MLKEMSeedPrivateKeyExpanded<ML-KEM-768>(no key)"
    );
    let unfilled = mldsa::MLDSA65PrivateKey::zeroized();
    assert_eq!(
        format!("{:?}", mldsa::MLDSA65PrivateKeyExpanded::from(&unfilled)),
        "MLDSAPrivateKeyExpanded<ML-DSA-65>(no key)"
    );
}

#[test]
fn display_is_the_same_as_debug() {
    let (_, full) = mlkem::MLKEM768PrivateKey::from_seed(&seed::<64>()).unwrap();
    let (_, low) = mlkem_lowmemory::MLKEM768SeedPrivateKey::from_seed(&seed::<64>()).unwrap();
    assert_eq!(format!("{full}"), format!("{full:?}"));
    assert_eq!(format!("{low}"), format!("{low:?}"));
    let expanded = mlkem::MLKEM768PrivateKeyExpanded::from(&full);
    assert_eq!(format!("{expanded}"), format!("{expanded:?}"));
    let expanded = mlkem_lowmemory::MLKEM768SeedPrivateKeyExpanded::from(&low);
    assert_eq!(format!("{expanded}"), format!("{expanded:?}"));

    let (_, full) = mldsa::MLDSA65PrivateKey::from_seed(&seed::<32>()).unwrap();
    let (_, low) = mldsa_lowmemory::MLDSA65SeedPrivateKey::from_seed(&seed::<32>()).unwrap();
    assert_eq!(format!("{full}"), format!("{full:?}"));
    assert_eq!(format!("{low}"), format!("{low:?}"));
    let expanded = mldsa::MLDSA65PrivateKeyExpanded::from(&full);
    assert_eq!(format!("{expanded}"), format!("{expanded:?}"));

    let unfilled = mlkem::MLKEM768PrivateKey::zeroized();
    assert_eq!(format!("{unfilled}"), "MLKEMPrivateKey<ML-KEM-768>(no key)");
}

/// The identifier a FrodoKEM-976 private key shows: over pkh = SHAKE256(seedA || b, len_sec),
/// the public key's encoding, 24 bytes for FrodoKEM-976.
fn frodokem976_id(pk: &frodokem::FrodoKEM976SHAKEPublicKey) -> String {
    let mut pkh = [0u8; 24];
    let mut shake = SHAKE256::new();
    bouncycastle_core::traits::Hash::do_update(&mut shake, &pk.encode());
    shake.into_squeezer().do_output_out(&mut pkh);
    id(&pkh)
}

#[test]
fn frodokem_keys_show_the_folded_pkh() {
    let seed = seed::<88>();
    let (pk, sk) = frodokem::FrodoKEM976SHAKEPrivateKey::from_seed(&seed).unwrap();
    let expected = frodokem976_id(&pk);
    assert_eq!(format!("{sk:?}"), format!("FrodoKEMPrivateKey<FrodoKEM-976-SHAKE>({expected})"));
    assert_eq!(format!("{sk}"), format!("{sk:?}"));
    // The public key shows the fold of its encoding, for which no hash is run, in both forms.
    let folded = public_id(&pk.encode());
    assert_ne!(folded, expected);
    assert_eq!(format!("{pk:?}"), format!("FrodoKEMPublicKey<FrodoKEM-976-SHAKE>({folded})"));
    assert_eq!(format!("{pk}"), format!("{pk:?}"));
    assert_eq!(
        format!("{:?}", frodokem::FrodoKEM976SHAKEPrivateKey::zeroized()),
        "FrodoKEMPrivateKey<FrodoKEM-976-SHAKE>(no key)"
    );
    // The seed key of the same pair shows the same identifier.
    let (low_pk, low) =
        frodokem_lowmemory::FrodoKEM976SHAKESeedPrivateKey::from_seed(&seed).unwrap();
    assert_eq!(
        format!("{low:?}"),
        format!("FrodoKEMSeedPrivateKey<FrodoKEM-976-SHAKE>({expected})")
    );
    assert_eq!(format!("{low_pk:?}"), format!("{pk:?}"));
    assert_eq!(format!("{low_pk}"), format!("{pk:?}"));
}

/// The expanded keys, which need `alloc`, show the identifier of the pair they were made from.
#[cfg(feature = "alloc")]
#[test]
fn frodokem_expanded_keys_show_the_folded_pkh() {
    let seed = seed::<88>();
    let (pk, _) = frodokem::FrodoKEM976SHAKEPrivateKey::from_seed(&seed).unwrap();
    let expected = frodokem976_id(&pk);
    let (_, xsk) = frodokem::FrodoKEM976SHAKEPrivateKeyExpanded::from_seed(&seed).unwrap();
    assert_eq!(
        format!("{xsk:?}"),
        format!("FrodoKEMPrivateKeyExpanded<FrodoKEM-976-SHAKE>({expected})")
    );
    assert_eq!(format!("{xsk}"), format!("{xsk:?}"));
    let xpk = frodokem::FrodoKEM976SHAKEPublicKeyExpanded::from(&pk);
    assert_eq!(
        format!("{xpk:?}"),
        format!("FrodoKEMPublicKeyExpanded<FrodoKEM-976-SHAKE>({})", public_id(&pk.encode()))
    );
    assert_eq!(format!("{xpk}"), format!("{xpk:?}"));
    assert_eq!(
        format!("{:?}", frodokem::FrodoKEM976SHAKEPrivateKeyExpanded::zeroized()),
        "FrodoKEMPrivateKeyExpanded<FrodoKEM-976-SHAKE>(no key)"
    );
}

#[test]
fn slhdsa_keys_show_the_folded_pk_root() {
    use bouncycastle_core::traits::PublicKey;
    let mut rng = HashDRBG_SHA512::new_from_os();

    // PK.root is the second half of the public key's encoding, PK.seed ∥ PK.root.
    let (pk, sk) = slhdsa::SLHDSA_SHA2_128f::keygen(&mut rng).unwrap();
    let expected = id(&pk.encode()[16..]);
    assert_eq!(format!("{sk:?}"), format!("SLHDSAPrivateKey<SLH-DSA-SHA2-128f>({expected})"));
    let (pk, sk) = slhdsa::SLHDSA_SHAKE_256f::keygen(&mut rng).unwrap();
    let expected = id(&pk.encode()[32..]);
    assert_eq!(format!("{sk:?}"), format!("SLHDSAPrivateKey<SLH-DSA-SHAKE-256f>({expected})"));
    assert_eq!(format!("{sk}"), format!("{sk:?}"));

    let unfilled = slhdsa::SLHDSA_SHA2_128sPrivateKey::zeroized();
    assert_eq!(format!("{unfilled:?}"), "SLHDSAPrivateKey<SLH-DSA-SHA2-128s>(no key)");
}
