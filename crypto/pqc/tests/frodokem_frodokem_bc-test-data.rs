//! Known-answer tests for the eight FrodoKEM parameter sets (976 and 1344, salted and ephemeral,
//! SHAKE and AES) against the `.rsp` files in bc-test-data, `pqc/crypto/frodo/`, run as
//! bc-java's `FrodoKEMVectorTest` runs them: each case seeds the NIST AES-256 CTR DRBG with its
//! `seed`, draws 𝑠 ‖ 𝑠𝑒𝑒𝑑𝑆𝐸 ‖ 𝑧 in one request for key generation (`KeyPairFromSeed`) and
//! 𝑢 ‖ 𝑠𝑎𝑙𝑡 in one request for encapsulation (`hazmat::EncapsWithRandomness`), and must reproduce
//! `pk`, `sk`, `ct` and `ss`; decapsulating `ct` (`DecapsulatingKey`) with the key decoded from
//! `sk` must give `ss` again.
//!
//! An optimised build runs all 100 cases of each file, and a build with debug assertions the first
//! three (`common::kat_cases_run`). A test whose data is not found fails.

mod common;

use bouncycastle_core::kem_key::DecapsulatingKey;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait};
use bouncycastle_core::traits::{KeyPairFromSeed, PrivateKey, PublicKey};
use bouncycastle_core_test_framework::test_data_loaders::bc_test_data;
use bouncycastle_pqc::frodokem::hazmat::EncapsWithRandomness;
use bouncycastle_pqc::frodokem::{
    CiphertextLen, EncapsRandomnessLen, FrodoKEM976AESParams, FrodoKEM976SHAKEParams,
    FrodoKEM1344AESParams, FrodoKEM1344SHAKEParams, FrodoKEMParams, FrodoKEMPrivateKey,
    FrodoKEMPublicKey, KeyGenRandomnessLen, PrivateKeyLen, PublicKeyLen, SharedSecretLen,
    eFrodoKEM976AESParams, eFrodoKEM976SHAKEParams, eFrodoKEM1344AESParams,
    eFrodoKEM1344SHAKEParams,
};
use common::{NistKatDrbg, kat_cases, kat_cases_run, parse_rsp};

const TEST_DATA_DIR: &str = "pqc/crypto/frodo";

fn run_rsp<
    P,
    const PK_LEN: usize,
    const SK_LEN: usize,
    const CT_LEN: usize,
    const SS_LEN: usize,
    const KG_LEN: usize,
    const ENC_LEN: usize,
>(
    file: &str,
) where
    P: PublicKeyLen<PK_LEN>
        + PrivateKeyLen<SK_LEN>
        + CiphertextLen<CT_LEN>
        + SharedSecretLen<SS_LEN>
        + KeyGenRandomnessLen<KG_LEN>
        + EncapsRandomnessLen<ENC_LEN>,
{
    let contents = bc_test_data(TEST_DATA_DIR, file);
    let cases = parse_rsp(&contents);
    let mut ran = 0;
    for case in kat_cases(file, &cases) {
        let count = case.count;
        let seed: [u8; 48] = case.bytes("seed").try_into().expect("a 48-byte seed");
        let mut drbg = NistKatDrbg::new(&seed);

        // Key generation.
        let mut keygen_rnd = [0u8; KG_LEN];
        drbg.random_bytes(&mut keygen_rnd);
        let mut sk = FrodoKEMPrivateKey::<P>::zeroized();
        FrodoKEMPrivateKey::from_seed_out(
            &common::seed(&keygen_rnd, P::MAX_SECURITY_STRENGTH),
            &mut sk,
        )
        .expect("keygen");
        let generated_pk = sk.pk().expect("a generated key holds its pk").encode();
        assert_eq!(generated_pk.as_slice(), case.bytes("pk"), "{file} count {count}: pk");
        assert_eq!(sk.encode().as_slice(), case.bytes("sk"), "{file} count {count}: sk");

        // Encapsulation to the public key as decoded from the file.
        let pk = FrodoKEMPublicKey::<P>::from_bytes(&case.bytes("pk")).expect("pk decodes");
        let mut encaps_rnd = [0u8; ENC_LEN];
        drbg.random_bytes(&mut encaps_rnd);
        let (ct, ss): ([u8; CT_LEN], KeyMaterial<SS_LEN>) = pk
            .encaps_with_randomness(&common::seed(&encaps_rnd, P::MAX_SECURITY_STRENGTH))
            .expect("encaps");
        assert_eq!(ct.as_slice(), case.bytes("ct"), "{file} count {count}: ct");
        assert_eq!(ss.ref_to_bytes(), case.bytes("ss"), "{file} count {count}: ss");

        // Decapsulation with the private key as decoded from the file.
        let sk_decoded =
            FrodoKEMPrivateKey::<P>::from_bytes(&case.bytes("sk")).expect("sk decodes");
        assert!(sk_decoded == sk, "{file} count {count}: decoded sk differs from generated sk");
        let ss_decaps =
            DecapsulatingKey::<(), CT_LEN, SS_LEN>::decaps(&sk_decoded, &ct, ()).expect("decaps");
        assert_eq!(ss_decaps.ref_to_bytes(), case.bytes("ss"), "{file} count {count}: decaps ss");
        ran += 1;
    }
    assert_eq!(ran, kat_cases_run(), "{file}: cases run");
}

/// Runs the file for parameter set `$p`, taking every length from the set.
macro_rules! run_rsp_for {
    ($p:ty, $file:expr) => {
        run_rsp::<
            $p,
            { <$p as FrodoKEMParams>::PK_LEN },
            { <$p as FrodoKEMParams>::SK_LEN },
            { <$p as FrodoKEMParams>::CT_LEN },
            { <$p as FrodoKEMParams>::SS_LEN },
            { <$p as FrodoKEMParams>::KEYGEN_RND_LEN },
            { <$p as FrodoKEMParams>::ENCAPS_RND_LEN },
        >($file)
    };
}

#[test]
fn frodokem976shake() {
    run_rsp_for!(FrodoKEM976SHAKEParams, "frodokem976shake.rsp");
}

#[test]
fn frodokem1344shake() {
    run_rsp_for!(FrodoKEM1344SHAKEParams, "frodokem1344shake.rsp");
}

#[test]
fn efrodokem976shake() {
    run_rsp_for!(eFrodoKEM976SHAKEParams, "efrodokem976shake.rsp");
}

#[test]
fn efrodokem1344shake() {
    run_rsp_for!(eFrodoKEM1344SHAKEParams, "efrodokem1344shake.rsp");
}

#[test]
fn frodokem976aes() {
    run_rsp_for!(FrodoKEM976AESParams, "frodokem976aes.rsp");
}

#[test]
fn frodokem1344aes() {
    run_rsp_for!(FrodoKEM1344AESParams, "frodokem1344aes.rsp");
}

#[test]
fn efrodokem976aes() {
    run_rsp_for!(eFrodoKEM976AESParams, "efrodokem976aes.rsp");
}

#[test]
fn efrodokem1344aes() {
    run_rsp_for!(eFrodoKEM1344AESParams, "efrodokem1344aes.rsp");
}
