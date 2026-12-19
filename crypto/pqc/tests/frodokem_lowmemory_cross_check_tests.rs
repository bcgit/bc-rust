//! The low-memory FrodoKEM module against the standard one, from one seed: the same public key
//! and the same full private-key encoding; each module decapsulates the other's encapsulations
//! to the same secret; and the two decapsulate every known-answer case run (`common::kat_cases_run`)
//! and every tampered ciphertext of `bc-java-rejections.txt` to identical shared secrets.
//!
//! Every check runs on all eight parameter sets, in every build.
//! A test whose data is not found fails.

mod common;

use bouncycastle_core::hazmat::FixedSeedRNG;
use bouncycastle_core::kem_key::{DecapsulatingKey, EncapsulatingKey};
use bouncycastle_core::key_material::KeyMaterialTrait;
use bouncycastle_core::traits::{KeyPairFromSeed, PrivateKey, PublicKey};
use bouncycastle_core_test_framework::test_data_loaders::bc_test_data;
use bouncycastle_pqc::frodokem::{
    CiphertextLen, EncapsRandomnessLen, FrodoKEM976AESParams, FrodoKEM976SHAKEParams,
    FrodoKEM1344AESParams, FrodoKEM1344SHAKEParams, FrodoKEMParams, KeyGenRandomnessLen,
    PrivateKeyLen, PublicKeyLen, SharedSecretLen, eFrodoKEM976AESParams, eFrodoKEM976SHAKEParams,
    eFrodoKEM1344AESParams, eFrodoKEM1344SHAKEParams,
};
use bouncycastle_pqc::{frodokem, frodokem_lowmemory};
use common::rejection_vectors::java_rejections;
use common::{kat_cases, kat_cases_run, kat_randomness, parse_rsp};

/// Both modules' key pairs from one seed.
fn pairs<P: KeyGenRandomnessLen<KG_LEN>, const KG_LEN: usize>(
    keygen_rnd: &[u8; KG_LEN],
) -> (
    frodokem::FrodoKEMPublicKey<P>,
    frodokem::FrodoKEMPrivateKey<P>,
    frodokem_lowmemory::FrodoKEMPublicKey<P>,
    frodokem_lowmemory::FrodoKEMSeedPrivateKey<P>,
) {
    let seed = common::seed(keygen_rnd, P::MAX_SECURITY_STRENGTH);
    let (pk, sk) = frodokem::FrodoKEMPrivateKey::<P>::from_seed(&seed).unwrap();
    let (lpk, lsk) = frodokem_lowmemory::FrodoKEMSeedPrivateKey::<P>::from_seed(&seed).unwrap();
    (pk, sk, lpk, lsk)
}

fn round_trips<
    P,
    const PK_LEN: usize,
    const SK_LEN: usize,
    const CT_LEN: usize,
    const SS_LEN: usize,
    const KG_LEN: usize,
>()
where
    P: PublicKeyLen<PK_LEN>
        + PrivateKeyLen<SK_LEN>
        + CiphertextLen<CT_LEN>
        + SharedSecretLen<SS_LEN>
        + KeyGenRandomnessLen<KG_LEN>,
{
    let name = P::ALG_NAME;
    let keygen_rnd: [u8; KG_LEN] = core::array::from_fn(|i| (i as u8).wrapping_mul(29) ^ 0x5a);
    let (pk, sk, lpk, lsk) = pairs::<P, KG_LEN>(&keygen_rnd);

    // The same public key, and the seed key's full encoding is the standard key's.
    assert_eq!(pk.encode(), lpk.encode(), "{name}: public keys");
    assert_eq!(sk.encode(), lsk.encode_full_sk::<SK_LEN>(), "{name}: full private key");
    // The seed key's seed makes the standard key of the pair.
    let (_, from_seed) = frodokem::FrodoKEMPrivateKey::<P>::from_seed(&lsk.seed()).unwrap();
    assert!(from_seed == sk, "{name}: standard key from the seed key's seed");

    // Each module decapsulates the other's encapsulations.
    // A fixed-seed RNG, so that a failure reproduces.
    let mut rng = FixedSeedRNG::new(core::array::from_fn::<u8, 256, _>(|i| {
        (i as u8).wrapping_mul(71) ^ 0x3c
    }));
    let (ct, ss) = EncapsulatingKey::<(), CT_LEN, SS_LEN>::encaps(&pk, &mut rng, ()).unwrap();
    let low = DecapsulatingKey::<(), CT_LEN, SS_LEN>::decaps(&lsk, &ct, ()).unwrap();
    assert_eq!(low.ref_to_bytes(), ss.ref_to_bytes(), "{name}: low-memory decaps of standard ct");
    let (ct, ss) = EncapsulatingKey::<(), CT_LEN, SS_LEN>::encaps(&lpk, &mut rng, ()).unwrap();
    let std = DecapsulatingKey::<(), CT_LEN, SS_LEN>::decaps(&sk, &ct, ()).unwrap();
    assert_eq!(std.ref_to_bytes(), ss.ref_to_bytes(), "{name}: standard decaps of low-memory ct");
}

fn vectors<P, const KG_LEN: usize, const ENC_LEN: usize, const CT_LEN: usize, const SS_LEN: usize>(
    file: &str,
) where
    P: KeyGenRandomnessLen<KG_LEN>
        + EncapsRandomnessLen<ENC_LEN>
        + CiphertextLen<CT_LEN>
        + SharedSecretLen<SS_LEN>,
{
    let contents = bc_test_data("pqc/crypto/frodo", file);
    let java = java_rejections();
    let cases = parse_rsp(&contents);
    let decaps_both = |sk: &frodokem::FrodoKEMPrivateKey<P>,
                       lsk: &frodokem_lowmemory::FrodoKEMSeedPrivateKey<P>,
                       ct: &[u8; CT_LEN]| {
        let a = DecapsulatingKey::<(), CT_LEN, SS_LEN>::decaps(sk, ct, ()).unwrap();
        let b = DecapsulatingKey::<(), CT_LEN, SS_LEN>::decaps(lsk, ct, ()).unwrap();
        (a.ref_to_bytes().to_vec(), b.ref_to_bytes().to_vec())
    };

    // Every known-answer case run: the file's ciphertext, and one with a bit of 𝑐2 flipped.
    let mut ran = 0;
    for case in kat_cases(file, &cases) {
        let (keygen_rnd, _) = kat_randomness::<KG_LEN, ENC_LEN>(case);
        let (_, sk, _, lsk) = pairs::<P, KG_LEN>(&keygen_rnd);
        let mut ct: [u8; CT_LEN] = case.bytes("ct").try_into().unwrap();
        let (a, b) = decaps_both(&sk, &lsk, &ct);
        assert_eq!(a, b, "{file} count {}: ss", case.count);
        assert_eq!(a, case.bytes("ss"), "{file} count {}: ss", case.count);
        ct[CT_LEN - 1] ^= 0x80;
        let (a, b) = decaps_both(&sk, &lsk, &ct);
        assert_eq!(a, b, "{file} count {}: rejection ss", case.count);
        assert_ne!(a, case.bytes("ss"), "{file} count {}: tampered ct not rejected", case.count);
        ran += 1;
    }
    assert_eq!(ran, kat_cases_run(), "{file}: cases run");

    // Every Java rejection row of the file.
    let mut rows = 0;
    for &(_, count, offset, mask, _) in java.iter().filter(|r| r.0 == file) {
        let (keygen_rnd, _) = kat_randomness::<KG_LEN, ENC_LEN>(&cases[count]);
        let (_, sk, _, lsk) = pairs::<P, KG_LEN>(&keygen_rnd);
        let mut ct: [u8; CT_LEN] = cases[count].bytes("ct").try_into().unwrap();
        ct[offset] ^= mask;
        let (a, b) = decaps_both(&sk, &lsk, &ct);
        assert_eq!(a, b, "{file} count {count}: offset {offset}, mask {mask:#04x}");
        assert_ne!(a, cases[count].bytes("ss"), "{file} count {count}: not rejected");
        rows += 1;
    }
    assert_eq!(rows, if P::SALT_LEN > 0 { 12 } else { 9 }, "{file}: rejection rows");
}

macro_rules! round_trips_for {
    ($p:ty) => {
        round_trips::<
            $p,
            { <$p as FrodoKEMParams>::PK_LEN },
            { <$p as FrodoKEMParams>::SK_LEN },
            { <$p as FrodoKEMParams>::CT_LEN },
            { <$p as FrodoKEMParams>::SS_LEN },
            { <$p as FrodoKEMParams>::KEYGEN_RND_LEN },
        >()
    };
}

macro_rules! vectors_for {
    ($p:ty, $file:expr) => {
        vectors::<
            $p,
            { <$p as FrodoKEMParams>::KEYGEN_RND_LEN },
            { <$p as FrodoKEMParams>::ENCAPS_RND_LEN },
            { <$p as FrodoKEMParams>::CT_LEN },
            { <$p as FrodoKEMParams>::SS_LEN },
        >($file)
    };
}

#[test]
fn round_trips_between_the_modules() {
    round_trips_for!(FrodoKEM976SHAKEParams);
    round_trips_for!(eFrodoKEM1344SHAKEParams);
    round_trips_for!(FrodoKEM976AESParams);
    round_trips_for!(eFrodoKEM1344AESParams);
    round_trips_for!(FrodoKEM1344SHAKEParams);
    round_trips_for!(eFrodoKEM976SHAKEParams);
    round_trips_for!(FrodoKEM1344AESParams);
    round_trips_for!(eFrodoKEM976AESParams);
}

#[test]
fn identical_secrets_frodokem976shake() {
    vectors_for!(FrodoKEM976SHAKEParams, "frodokem976shake.rsp");
}

#[test]
fn identical_secrets_frodokem1344shake() {
    vectors_for!(FrodoKEM1344SHAKEParams, "frodokem1344shake.rsp");
}

#[test]
fn identical_secrets_efrodokem976shake() {
    vectors_for!(eFrodoKEM976SHAKEParams, "efrodokem976shake.rsp");
}

#[test]
fn identical_secrets_efrodokem1344shake() {
    vectors_for!(eFrodoKEM1344SHAKEParams, "efrodokem1344shake.rsp");
}

#[test]
fn identical_secrets_frodokem976aes() {
    vectors_for!(FrodoKEM976AESParams, "frodokem976aes.rsp");
}

#[test]
fn identical_secrets_frodokem1344aes() {
    vectors_for!(FrodoKEM1344AESParams, "frodokem1344aes.rsp");
}

#[test]
fn identical_secrets_efrodokem976aes() {
    vectors_for!(eFrodoKEM976AESParams, "efrodokem976aes.rsp");
}

#[test]
fn identical_secrets_efrodokem1344aes() {
    vectors_for!(eFrodoKEM1344AESParams, "efrodokem1344aes.rsp");
}
