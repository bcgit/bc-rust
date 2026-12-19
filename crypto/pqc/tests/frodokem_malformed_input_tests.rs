//! Malformed and random input to both FrodoKEM modules, every parameter set: public key, private
//! key and seed decoding of random and structurally bad bytes, and decapsulation of random and
//! structurally bad ciphertexts. Nothing may panic; decoding either succeeds where every string of
//! that length is a key, or returns its documented error; and decapsulation of a ciphertext that
//! was not made to the key rejects implicitly, giving exactly SHAKE256(𝑐 ‖ 𝑠, 𝑙𝑒𝑛𝑠𝑒𝑐) (Section 8.3,
//! steps 15-16), the same in both modules.
//!
//! The bytes come from the NIST AES-256 CTR DRBG seeded with a fixed 48-byte seed, printed at the
//! start of each test; set `FRODOKEM_PROPERTY_SEED` to 96 hex digits to run with another, and a
//! failure reproduces from the seed it prints.

mod common;

use bouncycastle_core::hex;
use bouncycastle_core::kem_key::DecapsulatingKey;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_core::traits::{Hash, KeyPairFromSeed, PrivateKey, PublicKey, XOF, XOFSqueezer};
use bouncycastle_digest::sha3::SHAKE256;
use bouncycastle_pqc::frodokem::{
    CiphertextLen, FrodoKEM976AESParams, FrodoKEM976SHAKEParams, FrodoKEM1344AESParams,
    FrodoKEM1344SHAKEParams, FrodoKEMParams, KeyGenRandomnessLen, PrivateKeyLen, PublicKeyLen,
    SharedSecretLen, eFrodoKEM976AESParams, eFrodoKEM976SHAKEParams, eFrodoKEM1344AESParams,
    eFrodoKEM1344SHAKEParams,
};
use bouncycastle_pqc::{frodokem, frodokem_lowmemory};
use common::NistKatDrbg;

/// Random byte strings and random ciphertexts tried per set and module.
const ROUNDS: usize = 12;

fn drbg(test: &str) -> NistKatDrbg {
    let seed: [u8; 48] = match std::env::var("FRODOKEM_PROPERTY_SEED") {
        Ok(hex_seed) => hex::decode(&hex_seed)
            .ok()
            .and_then(|b| b.try_into().ok())
            .expect("FRODOKEM_PROPERTY_SEED is 96 hex digits"),
        Err(_) => core::array::from_fn(|i| (i as u8).wrapping_mul(53).wrapping_add(7)),
    };
    println!("{test}: FRODOKEM_PROPERTY_SEED={}", hex::encode(seed));
    NistKatDrbg::new(&seed)
}

fn random_bytes(drbg: &mut NistKatDrbg, len: usize) -> Vec<u8> {
    let mut v = vec![0u8; len];
    drbg.random_bytes(&mut v);
    v
}

/// A random length that is not `len`: from 0 to twice `len`.
fn wrong_len(drbg: &mut NistKatDrbg, len: usize) -> usize {
    let mut b = [0u8; 4];
    drbg.random_bytes(&mut b);
    let l = u32::from_le_bytes(b) as usize % (2 * len + 1);
    if l == len { len + 1 } else { l }
}

/// SHAKE256(𝑐 ‖ 𝑠, 𝑙𝑒𝑛𝑠𝑒𝑐): the shared secret of an implicit rejection.
fn rejection_secret(ct: &[u8], s: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; s.len()];
    let mut h = SHAKE256::new();
    h.do_update(ct);
    h.do_update(s);
    h.into_squeezer().do_output_out(&mut out);
    out
}

fn decoding<P, const PK_LEN: usize, const SK_LEN: usize, const KG_LEN: usize>()
where
    P: PublicKeyLen<PK_LEN> + PrivateKeyLen<SK_LEN> + KeyGenRandomnessLen<KG_LEN>,
{
    let name = P::ALG_NAME;
    let mut drbg = drbg(name);
    for round in 0..ROUNDS {
        // Every string of a public key's length is a public key, in both modules.
        let pk = random_bytes(&mut drbg, PK_LEN);
        assert!(frodokem::FrodoKEMPublicKey::<P>::from_bytes(&pk).is_ok(), "{name} {round}");
        assert!(frodokem_lowmemory::FrodoKEMPublicKey::<P>::from_bytes(&pk).is_ok());
        // Every string of the seed's length is a seed key.
        let seed = random_bytes(&mut drbg, KG_LEN);
        assert!(frodokem_lowmemory::FrodoKEMSeedPrivateKey::<P>::from_bytes(&seed).is_ok());
        // A random string of a private key's length is refused: its 𝑝𝑘ℎ is not its public key's
        // hash, but for a chance of 2^-(8 𝑙𝑒𝑛𝑠𝑒𝑐).
        let sk = random_bytes(&mut drbg, SK_LEN);
        assert!(frodokem::FrodoKEMPrivateKey::<P>::from_bytes(&sk).is_err(), "{name} {round}");
        // Every wrong length is refused, by every decoder, without a panic.
        for (what, len) in [("pk", PK_LEN), ("sk", SK_LEN), ("seed", KG_LEN)] {
            let wrong = wrong_len(&mut drbg, len);
            let bytes = random_bytes(&mut drbg, wrong);
            let refused = match what {
                "pk" => {
                    frodokem::FrodoKEMPublicKey::<P>::from_bytes(&bytes).is_err()
                        && frodokem_lowmemory::FrodoKEMPublicKey::<P>::from_bytes(&bytes).is_err()
                }
                "sk" => frodokem::FrodoKEMPrivateKey::<P>::from_bytes(&bytes).is_err(),
                _ => frodokem_lowmemory::FrodoKEMSeedPrivateKey::<P>::from_bytes(&bytes).is_err(),
            };
            assert!(refused, "{name} {round}: {what} of length {} accepted", bytes.len());
        }
    }
    // Structurally bad private keys: a genuine key with one byte of 𝑝𝑘ℎ, of 𝑏 or of 𝑠𝑒𝑒𝑑A changed
    // is refused; with 𝑠 or S^T changed it loads (𝑝𝑘ℎ does not cover them). All-zero and all-0xFF
    // strings are refused.
    let km =
        KeyMaterial::<KG_LEN>::from_bytes_as_type(&random_bytes(&mut drbg, KG_LEN), KeyType::Seed)
            .unwrap();
    let (_, sk) = frodokem::FrodoKEMPrivateKey::<P>::from_seed(&km).unwrap();
    let good: [u8; SK_LEN] = sk.encode();
    let (sec, pk_len) = (P::SEC_LEN, PK_LEN);
    for (what, offset, loads) in [
        ("pkh", SK_LEN - 1, false),
        ("b", sec + pk_len - 1, false),
        ("seedA", sec, false),
        ("s", 0, true),
        ("S^T", sec + pk_len, true),
    ] {
        let mut bad = good;
        bad[offset] ^= 0x80;
        assert_eq!(
            frodokem::FrodoKEMPrivateKey::<P>::from_bytes(&bad).is_ok(),
            loads,
            "{name}: {what}"
        );
    }
    assert!(frodokem::FrodoKEMPrivateKey::<P>::from_bytes(&[0u8; SK_LEN]).is_err());
    assert!(frodokem::FrodoKEMPrivateKey::<P>::from_bytes(&[0xffu8; SK_LEN]).is_err());
}

fn decapsulation<P, const CT_LEN: usize, const SS_LEN: usize, const KG_LEN: usize>()
where
    P: CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN> + KeyGenRandomnessLen<KG_LEN>,
{
    let name = P::ALG_NAME;
    let mut drbg = drbg(name);
    let seed = random_bytes(&mut drbg, KG_LEN);
    let km = KeyMaterial::<KG_LEN>::from_bytes_as_type(&seed, KeyType::Seed).unwrap();
    let (_, sk) = frodokem::FrodoKEMPrivateKey::<P>::from_seed(&km).unwrap();
    let (_, lsk) = frodokem_lowmemory::FrodoKEMSeedPrivateKey::<P>::from_seed(&km).unwrap();
    let s = &seed[..P::SEC_LEN];

    let mut cts: Vec<[u8; CT_LEN]> =
        (0..ROUNDS).map(|_| random_bytes(&mut drbg, CT_LEN).try_into().unwrap()).collect();
    cts.push([0u8; CT_LEN]);
    cts.push([0xffu8; CT_LEN]);
    let mut alternating = [0u8; CT_LEN];
    for (i, b) in alternating.iter_mut().enumerate() {
        *b = if i % 2 == 0 { 0x80 } else { 0x00 };
    }
    cts.push(alternating);

    for (i, ct) in cts.iter().enumerate() {
        let a = DecapsulatingKey::<(), CT_LEN, SS_LEN>::decaps(&sk, ct, ()).expect("decaps");
        let b = DecapsulatingKey::<(), CT_LEN, SS_LEN>::decaps(&lsk, ct, ()).expect("decaps");
        assert_eq!(a.ref_to_bytes(), b.ref_to_bytes(), "{name} ct {i}: the modules differ");
        assert_eq!(
            a.ref_to_bytes(),
            rejection_secret(ct, s),
            "{name} ct {i}: not the rejection secret"
        );
        assert_eq!(a.key_type(), KeyType::CryptographicRandom, "{name} ct {i}");
    }
}

macro_rules! lengths {
    ($p:ty, $f:ident, $($c:ident),*) => {
        $f::<$p, $({ <$p as FrodoKEMParams>::$c }),*>()
    };
}

macro_rules! on_sets {
    ($f:ident, $($c:ident),*) => {
        lengths!(FrodoKEM976SHAKEParams, $f, $($c),*);
        lengths!(FrodoKEM1344SHAKEParams, $f, $($c),*);
        lengths!(eFrodoKEM976SHAKEParams, $f, $($c),*);
        lengths!(eFrodoKEM1344SHAKEParams, $f, $($c),*);
        lengths!(FrodoKEM976AESParams, $f, $($c),*);
        lengths!(FrodoKEM1344AESParams, $f, $($c),*);
        lengths!(eFrodoKEM976AESParams, $f, $($c),*);
        lengths!(eFrodoKEM1344AESParams, $f, $($c),*);
    };
}

#[test]
fn random_and_bad_key_bytes() {
    on_sets!(decoding, PK_LEN, SK_LEN, KEYGEN_RND_LEN);
}

#[test]
fn random_and_bad_ciphertexts_reject_implicitly_in_both_modules() {
    on_sets!(decapsulation, CT_LEN, SS_LEN, KEYGEN_RND_LEN);
}
