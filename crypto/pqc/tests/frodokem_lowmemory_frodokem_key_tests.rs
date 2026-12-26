//! The low-memory module's key encodings: the core framework's key suite, the public key's
//! encoding (the standard module's bytes), the seed key's encoding as its seed, the lengths
//! `from_bytes` accepts, and the keys' sizes in memory.

use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::traits::{KeyPairFromSeed, KeyPairGenerator, PrivateKey, PublicKey};
use bouncycastle_core_test_framework::kem::TestFrameworkKEMKeys;
use bouncycastle_pqc::frodokem_lowmemory::{
    FrodoKEM976AESParams, FrodoKEM976SHAKEParams, FrodoKEM1344AESParams, FrodoKEM1344SHAKEParams,
    FrodoKEMParams, FrodoKEMPublicKey, FrodoKEMSeedPrivateKey, KeyGenRandomnessLen, PublicKeyLen,
    eFrodoKEM976AESParams, eFrodoKEM976SHAKEParams, eFrodoKEM1344AESParams,
    eFrodoKEM1344SHAKEParams,
};

/// A fixed-seed RNG of 4096 bytes that do not repeat within a draw, so that runs reproduce and
/// two consecutive generations still differ.
fn fixed_rng() -> FixedSeedRNG<[u8; 4096]> {
    FixedSeedRNG::new(core::array::from_fn(|i| {
        ((i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 56) as u8
    }))
}

fn check<P, const KG_LEN: usize, const PK_LEN: usize>(sk_in_memory: usize)
where
    P: KeyGenRandomnessLen<KG_LEN> + PublicKeyLen<PK_LEN>,
{
    let name = P::ALG_NAME;
    TestFrameworkKEMKeys::new()
        .test_keys::<FrodoKEMPublicKey<P>, FrodoKEMSeedPrivateKey<P>, PK_LEN, KG_LEN>(|| {
            FrodoKEMSeedPrivateKey::<P>::generate(&mut fixed_rng())
        });

    // Sizes in memory: the public key is its encoding and 𝑝𝑘ℎ; the seed key is its seed, 𝑠𝑒𝑒𝑑A
    // and 𝑝𝑘ℎ.
    assert_eq!(size_of::<FrodoKEMPublicKey<P>>(), PK_LEN + P::SS_LEN, "{name}: pk in memory");
    assert_eq!(size_of::<FrodoKEMSeedPrivateKey<P>>(), sk_in_memory, "{name}: sk in memory");
    assert_eq!(sk_in_memory, KG_LEN + 16 + P::SS_LEN, "{name}: seed + seedA + pkh");

    let bytes: [u8; KG_LEN] = core::array::from_fn(|i| i as u8);
    let seed = KeyMaterial::<KG_LEN>::from_bytes_as_type(&bytes, KeyType::Seed).unwrap();
    let (pk, sk) = FrodoKEMSeedPrivateKey::<P>::from_seed(&seed).unwrap();

    // Round trips: the public key, and the seed key as its seed.
    let pk_bytes = pk.encode();
    let mut pk_out = [0xAAu8; PK_LEN];
    assert_eq!(pk.encode_out(&mut pk_out), PK_LEN, "{name}: pk encode_out count");
    assert_eq!(pk_out, pk_bytes, "{name}: pk encode_out");
    assert!(FrodoKEMPublicKey::<P>::from_bytes(&pk_bytes).unwrap() == pk, "{name}: pk");

    // Public keys that differ only in 𝑠𝑒𝑒𝑑A, and only in 𝑏, are different keys.
    let mut other_seed_a = pk_bytes;
    other_seed_a[0] ^= 1;
    assert!(FrodoKEMPublicKey::<P>::from_bytes(&other_seed_a).unwrap() != pk, "{name}: seedA");
    let mut other_b = pk_bytes;
    other_b[PK_LEN - 1] ^= 1;
    assert!(FrodoKEMPublicKey::<P>::from_bytes(&other_b).unwrap() != pk, "{name}: b");

    // Seed keys from different seeds are different keys, and a key equals itself decoded.
    let mut other_bytes = bytes;
    other_bytes[KG_LEN - 1] ^= 1;
    let other = FrodoKEMSeedPrivateKey::<P>::from_bytes(&other_bytes).unwrap();
    assert!(other != sk, "{name}: seed keys of different seeds");
    assert!(other == other.clone(), "{name}: a seed key equals its copy");
    let sk_bytes: [u8; KG_LEN] = sk.encode();
    assert_eq!(sk_bytes, bytes, "{name}: the encoding is the seed");
    let mut out = [0xAAu8; KG_LEN];
    assert_eq!(sk.encode_out(&mut out), KG_LEN);
    assert_eq!(out, bytes);
    assert!(FrodoKEMSeedPrivateKey::<P>::from_bytes(&sk_bytes).unwrap() == sk, "{name}: sk");

    // The public key is the standard module's, byte for byte.
    let (std_pk, _) =
        bouncycastle_pqc::frodokem::FrodoKEMPrivateKey::<P>::from_seed(&seed).unwrap();
    assert_eq!(std_pk.encode(), pk_bytes, "{name}: the standard module's public key");

    // Wrong lengths are refused.
    assert!(FrodoKEMPublicKey::<P>::from_bytes(&pk_bytes[..PK_LEN - 1]).is_err());
    assert!(FrodoKEMSeedPrivateKey::<P>::from_bytes(&sk_bytes[..KG_LEN - 1]).is_err());
    assert!(
        FrodoKEMSeedPrivateKey::<P>::from_bytes(&[sk_bytes.as_slice(), &[0]].concat()).is_err()
    );
}

macro_rules! check_for {
    ($p:ty, $sk:expr) => {
        check::<$p, { <$p as FrodoKEMParams>::KEYGEN_RND_LEN }, { <$p as FrodoKEMParams>::PK_LEN }>(
            $sk,
        )
    };
}

#[test]
fn frodokem976shake_keys() {
    check_for!(FrodoKEM976SHAKEParams, 128);
}

#[test]
fn frodokem1344shake_keys() {
    check_for!(FrodoKEM1344SHAKEParams, 160);
}

#[test]
fn efrodokem976shake_keys() {
    check_for!(eFrodoKEM976SHAKEParams, 104);
}

#[test]
fn efrodokem1344shake_keys() {
    check_for!(eFrodoKEM1344SHAKEParams, 128);
}

#[test]
fn frodokem976aes_keys() {
    check_for!(FrodoKEM976AESParams, 128);
}

#[test]
fn frodokem1344aes_keys() {
    check_for!(FrodoKEM1344AESParams, 160);
}

#[test]
fn efrodokem976aes_keys() {
    check_for!(eFrodoKEM976AESParams, 104);
}

#[test]
fn efrodokem1344aes_keys() {
    check_for!(eFrodoKEM1344AESParams, 128);
}
