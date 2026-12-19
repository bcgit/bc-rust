//! Known-answer tests for the low-memory FrodoKEM module against the `.rsp` files in bc-test-data,
//! `pqc/crypto/frodo/`, run as `frodokem_frodokem_bc-test-data.rs` runs them: from each case's
//! DRBG, the seed key from 𝑠 ‖ 𝑠𝑒𝑒𝑑𝑆𝐸 ‖ 𝑧 must give the file's `pk`, its seed encoding must be
//! that seed and its full encoding the file's `sk`; encapsulation with 𝑢 ‖ 𝑠𝑎𝑙𝑡 (in this
//! module's in-place form) must give `ct` and `ss`, and the seed key must decapsulate `ct` to `ss`.
//!
//! An optimised build runs all 100 cases of each file, and a build with debug assertions the first
//! three (`common::kat_cases_run`). A test whose data is not found fails.

mod common;

use bouncycastle_core::kem_key::DecapsulatingKey;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait};
use bouncycastle_core::traits::{KeyPairFromSeed, PrivateKey, PublicKey};
use bouncycastle_core_test_framework::test_data_loaders::bc_test_data;
use bouncycastle_pqc::frodokem_lowmemory::hazmat::EncapsWithRandomness;
use bouncycastle_pqc::frodokem_lowmemory::{
    CiphertextLen, EncapsRandomnessLen, FrodoKEM976AESParams, FrodoKEM976SHAKEParams,
    FrodoKEM1344AESParams, FrodoKEM1344SHAKEParams, FrodoKEMParams, FrodoKEMPublicKey,
    FrodoKEMSeedPrivateKey, KeyGenRandomnessLen, PrivateKeyLen, PublicKeyLen, SharedSecretLen,
    eFrodoKEM976AESParams, eFrodoKEM976SHAKEParams, eFrodoKEM1344AESParams,
    eFrodoKEM1344SHAKEParams,
};
use common::{kat_cases, kat_cases_run, kat_randomness, parse_rsp};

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
        let (keygen_rnd, encaps_rnd) = kat_randomness::<KG_LEN, ENC_LEN>(case);

        // Key generation into a seed key.
        let seed = common::seed(&keygen_rnd, P::MAX_SECURITY_STRENGTH);
        let mut sk = FrodoKEMSeedPrivateKey::<P>::zeroized();
        FrodoKEMSeedPrivateKey::from_seed_out(&seed, &mut sk).expect("keygen");
        let pk = sk.pk().expect("a generated key has a public key");
        assert_eq!(pk.encode().as_slice(), case.bytes("pk"), "{file} count {count}: pk");
        assert_eq!(sk.encode(), keygen_rnd, "{file} count {count}: seed encoding");
        let full: [u8; SK_LEN] = sk.encode_full_sk();
        assert_eq!(full.as_slice(), case.bytes("sk"), "{file} count {count}: full sk");

        // Encapsulation to the public key as decoded from the file.
        let pk = FrodoKEMPublicKey::<P>::from_bytes(&case.bytes("pk")).expect("pk decodes");
        let (ct, ss): ([u8; CT_LEN], KeyMaterial<SS_LEN>) = pk
            .encaps_with_randomness(&common::seed(&encaps_rnd, P::MAX_SECURITY_STRENGTH))
            .expect("encaps");
        assert_eq!(ct.as_slice(), case.bytes("ct"), "{file} count {count}: ct");
        assert_eq!(ss.ref_to_bytes(), case.bytes("ss"), "{file} count {count}: ss");

        // Decapsulation with the seed key, as decoded from its own encoding.
        let decoded = FrodoKEMSeedPrivateKey::<P>::from_bytes(&keygen_rnd).expect("seed decodes");
        assert!(decoded == sk, "{file} count {count}: decoded seed key");
        let ss_decaps =
            DecapsulatingKey::<(), CT_LEN, SS_LEN>::decaps(&decoded, &ct, ()).expect("decaps");
        assert_eq!(ss_decaps.ref_to_bytes(), case.bytes("ss"), "{file} count {count}: decaps ss");
        ran += 1;
    }
    assert_eq!(ran, kat_cases_run(), "{file}: cases run");
}

/// Runs the file for parameter set `$p`, taking every length from the set; `SK_LEN` is the
/// specification's private-key length, which `encode_full_sk` produces.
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
