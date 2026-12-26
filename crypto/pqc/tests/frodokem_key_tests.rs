//! FrodoKEM key encodings: the core framework's key suite, round trips, the lengths `from_bytes`
//! accepts, and the private key's check of its stored 𝑝𝑘ℎ against the public key it holds.

use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::traits::{KeyPairFromSeed, KeyPairGenerator, PrivateKey, PublicKey};
use bouncycastle_core_test_framework::kem::TestFrameworkKEMKeys;
use bouncycastle_pqc::frodokem::{
    FrodoKEM976AESParams, FrodoKEM976SHAKEParams, FrodoKEM1344AESParams, FrodoKEM1344SHAKEParams,
    FrodoKEMParams, FrodoKEMPrivateKey, FrodoKEMPublicKey, KeyGenRandomnessLen, PrivateKeyLen,
    PublicKeyLen, eFrodoKEM976AESParams, eFrodoKEM976SHAKEParams, eFrodoKEM1344AESParams,
    eFrodoKEM1344SHAKEParams,
};

/// A fixed-seed RNG of 4096 bytes that do not repeat within a draw, so that runs reproduce and
/// two consecutive generations still differ.
fn fixed_rng() -> FixedSeedRNG<[u8; 4096]> {
    FixedSeedRNG::new(core::array::from_fn(|i| {
        ((i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 56) as u8
    }))
}

fn key_pair<P, const KG_LEN: usize>() -> FrodoKEMPrivateKey<P>
where
    P: KeyGenRandomnessLen<KG_LEN>,
{
    let mut randomness = [0u8; KG_LEN];
    for (i, b) in randomness.iter_mut().enumerate() {
        *b = i as u8;
    }
    let seed = KeyMaterial::<KG_LEN>::from_bytes_as_type(&randomness, KeyType::Seed).unwrap();
    FrodoKEMPrivateKey::<P>::from_seed(&seed).unwrap().1
}

fn check<P, const KG_LEN: usize, const PK_LEN: usize, const SK_LEN: usize>()
where
    P: KeyGenRandomnessLen<KG_LEN> + PublicKeyLen<PK_LEN> + PrivateKeyLen<SK_LEN>,
{
    let name = P::ALG_NAME;
    TestFrameworkKEMKeys::new()
        .test_keys::<FrodoKEMPublicKey<P>, FrodoKEMPrivateKey<P>, PK_LEN, SK_LEN>(|| {
            FrodoKEMPrivateKey::<P>::generate(&mut fixed_rng())
        });
    let sk = key_pair::<P, KG_LEN>();
    let pk = sk.pk().unwrap().clone();

    // The private key holds its encoding's length and no more; the public key its encoding
    // and 𝑝𝑘ℎ, which the private key's encoding ends with.
    assert_eq!(size_of::<FrodoKEMPublicKey<P>>(), PK_LEN + P::SS_LEN, "{name}: pk in memory");
    assert_eq!(size_of::<FrodoKEMPrivateKey<P>>(), SK_LEN, "{name}: sk in memory");

    // Round trips, through both encoders.
    let pk_bytes = pk.encode();
    let mut pk_out = [0xAAu8; PK_LEN];
    assert_eq!(pk.encode_out(&mut pk_out), PK_LEN);
    assert_eq!(pk_out, pk_bytes, "{name}: pk encode_out");
    assert!(FrodoKEMPublicKey::<P>::from_bytes(&pk_bytes).unwrap() == pk, "{name}: pk round trip");

    let sk_bytes = sk.encode();
    let mut sk_out = [0xAAu8; SK_LEN];
    assert_eq!(sk.encode_out(&mut sk_out), SK_LEN);
    assert_eq!(sk_out, sk_bytes, "{name}: sk encode_out");
    let decoded = FrodoKEMPrivateKey::<P>::from_bytes(&sk_bytes).unwrap();
    assert!(decoded == sk, "{name}: sk round trip");
    assert!(decoded.pk().unwrap() == &pk, "{name}: sk holds pk");

    // The private key holds the public key's encoding after 𝑠.
    assert_eq!(&sk_bytes[P::SEC_LEN..P::SEC_LEN + PK_LEN], pk_bytes.as_slice(), "{name}: layout");

    // Wrong lengths are refused.
    assert!(FrodoKEMPublicKey::<P>::from_bytes(&pk_bytes[..PK_LEN - 1]).is_err(), "{name}");
    assert!(FrodoKEMPublicKey::<P>::from_bytes(&[pk_bytes.as_slice(), &[0]].concat()).is_err());
    assert!(FrodoKEMPrivateKey::<P>::from_bytes(&sk_bytes[..SK_LEN - 1]).is_err(), "{name}");
    assert!(FrodoKEMPrivateKey::<P>::from_bytes(&[sk_bytes.as_slice(), &[0]].concat()).is_err());

    // A private key whose 𝑝𝑘ℎ is not the hash of its public key is refused: one byte of 𝑝𝑘ℎ
    // flipped, and one byte of 𝑏 flipped.
    let mut bad_pkh = sk_bytes;
    bad_pkh[SK_LEN - 1] ^= 1;
    assert!(FrodoKEMPrivateKey::<P>::from_bytes(&bad_pkh).is_err(), "{name}: pkh flipped");
    let mut bad_b = sk_bytes;
    bad_b[P::SEC_LEN + 16] ^= 1;
    assert!(FrodoKEMPrivateKey::<P>::from_bytes(&bad_b).is_err(), "{name}: b flipped");

    // 𝑠 and S^T are not covered by 𝑝𝑘ℎ and are taken as they are: any 16-bit S^T coefficient.
    let mut other_s_t = sk_bytes;
    other_s_t[P::SEC_LEN + PK_LEN] = 0xFF;
    other_s_t[P::SEC_LEN + PK_LEN + 1] = 0x7F;
    let other = FrodoKEMPrivateKey::<P>::from_bytes(&other_s_t).unwrap();
    assert!(other != sk, "{name}: S^T is compared");
    let mut other_s = sk_bytes;
    other_s[0] ^= 1;
    let other = FrodoKEMPrivateKey::<P>::from_bytes(&other_s).unwrap();
    assert!(other != sk, "{name}: s is compared");

    // Two coefficients of S^T that each differ by the same XOR: a comparison that XORed the
    // differences together would see them cancel.
    let mut two_s_t = sk_bytes;
    two_s_t[P::SEC_LEN + PK_LEN] ^= 1;
    two_s_t[P::SEC_LEN + PK_LEN + 2] ^= 1;
    let other = FrodoKEMPrivateKey::<P>::from_bytes(&two_s_t).unwrap();
    assert!(other != sk, "{name}: two S^T coefficients with one difference are compared");

    // Public keys that differ only in 𝑠𝑒𝑒𝑑A, and only in 𝑏, are different keys.
    let mut other_seed_a = pk_bytes;
    other_seed_a[0] ^= 1;
    assert!(FrodoKEMPublicKey::<P>::from_bytes(&other_seed_a).unwrap() != pk, "{name}: seedA");
    let mut other_b = pk_bytes;
    other_b[PK_LEN - 1] ^= 1;
    assert!(FrodoKEMPublicKey::<P>::from_bytes(&other_b).unwrap() != pk, "{name}: b");
}

macro_rules! check_for {
    ($p:ty) => {
        check::<
            $p,
            { <$p as FrodoKEMParams>::KEYGEN_RND_LEN },
            { <$p as FrodoKEMParams>::PK_LEN },
            { <$p as FrodoKEMParams>::SK_LEN },
        >()
    };
}

/// Runs `f` on a thread of 16 MiB: `check` holds several keys and encodings at once, under the
/// key generation's wipe, which an unoptimised build lays out in more than a test thread's
/// default stack.
fn on_large_stack(f: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new().stack_size(16 << 20).spawn(f).unwrap().join().unwrap();
}

#[test]
fn frodokem976shake_keys() {
    on_large_stack(|| check_for!(FrodoKEM976SHAKEParams));
}

#[test]
fn frodokem1344shake_keys() {
    on_large_stack(|| check_for!(FrodoKEM1344SHAKEParams));
}

#[test]
fn efrodokem976shake_keys() {
    on_large_stack(|| check_for!(eFrodoKEM976SHAKEParams));
}

#[test]
fn efrodokem1344shake_keys() {
    on_large_stack(|| check_for!(eFrodoKEM1344SHAKEParams));
}

#[test]
fn frodokem976aes_keys() {
    on_large_stack(|| check_for!(FrodoKEM976AESParams));
}

#[test]
fn frodokem1344aes_keys() {
    on_large_stack(|| check_for!(FrodoKEM1344AESParams));
}

#[test]
fn efrodokem976aes_keys() {
    on_large_stack(|| check_for!(eFrodoKEM976AESParams));
}

#[test]
fn efrodokem1344aes_keys() {
    on_large_stack(|| check_for!(eFrodoKEM1344AESParams));
}
