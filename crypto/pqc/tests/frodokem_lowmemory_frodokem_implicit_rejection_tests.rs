//! Implicit rejection in the low-memory module's decapsulation (Section 8.3, step 15): the seed key
//! of each case must reject the tampered ciphertexts of `bc-java-rejections.txt` to exactly the
//! shared secrets bc-java derives, as the standard module's key does in
//! `frodokem_implicit_rejection_tests.rs`, which says how the rows were made and which path each
//! takes. The seed key is made from the case's DRBG, as the file's key pair was. A test whose
//! data is not found fails.

mod common;

use bouncycastle_core::hex;
use bouncycastle_core::kem_key::DecapsulatingKey;
use bouncycastle_core::key_material::KeyMaterialTrait;
use bouncycastle_core::traits::KeyPairFromSeed;
use bouncycastle_core_test_framework::test_data_loaders::bc_test_data;
use bouncycastle_pqc::frodokem_lowmemory::{
    CiphertextLen, EncapsRandomnessLen, FrodoKEM976AESParams, FrodoKEM976SHAKEParams,
    FrodoKEM1344AESParams, FrodoKEM1344SHAKEParams, FrodoKEMParams, FrodoKEMSeedPrivateKey,
    KeyGenRandomnessLen, SharedSecretLen, eFrodoKEM976AESParams, eFrodoKEM976SHAKEParams,
    eFrodoKEM1344AESParams, eFrodoKEM1344SHAKEParams,
};
use common::rejection_vectors::{java_multi_rejections, java_rejections};
use common::{kat_randomness, parse_rsp};

fn check<P, const KG_LEN: usize, const ENC_LEN: usize, const CT_LEN: usize, const SS_LEN: usize>(
    file: &str,
) where
    P: KeyGenRandomnessLen<KG_LEN>
        + EncapsRandomnessLen<ENC_LEN>
        + CiphertextLen<CT_LEN>
        + SharedSecretLen<SS_LEN>,
{
    let contents = bc_test_data("pqc/crypto/frodo", file);
    let rows = java_rejections();
    let cases = parse_rsp(&contents);
    let mut checked = 0;
    for &(_, count, offset, mask, expected) in rows.iter().filter(|r| r.0 == file) {
        let case = &cases[count];
        let (keygen_rnd, _) = kat_randomness::<KG_LEN, ENC_LEN>(case);
        let seed = common::seed(&keygen_rnd, P::MAX_SECURITY_STRENGTH);
        let (_, sk) = FrodoKEMSeedPrivateKey::<P>::from_seed(&seed).expect("keygen");
        let mut ct: [u8; CT_LEN] = case.bytes("ct").try_into().expect("ct length");
        ct[offset] ^= mask;
        let ss = DecapsulatingKey::<(), CT_LEN, SS_LEN>::decaps(&sk, &ct, ()).expect("decaps");
        assert_eq!(
            hex::encode(ss.ref_to_bytes()),
            expected,
            "{file} count {count}: offset {offset}, mask {mask:#04x}"
        );
        checked += 1;
    }
    let parts = if P::SALT_LEN > 0 { 4 } else { 3 };
    assert_eq!(checked, 3 * parts, "{file}: rows checked");
}

/// The rows of `bc-java-multi-rejections.txt` for `file`, as the standard module's test checks
/// them, with the case's seed key.
fn check_multi<
    P,
    const KG_LEN: usize,
    const ENC_LEN: usize,
    const CT_LEN: usize,
    const SS_LEN: usize,
>(
    file: &str,
) where
    P: KeyGenRandomnessLen<KG_LEN>
        + EncapsRandomnessLen<ENC_LEN>
        + CiphertextLen<CT_LEN>
        + SharedSecretLen<SS_LEN>,
{
    let contents = bc_test_data("pqc/crypto/frodo", file);
    let rows = java_multi_rejections();
    let cases = parse_rsp(&contents);
    let mut checked = 0;
    for &(_, count, label, places, expected) in rows.iter().filter(|r| r.0 == file) {
        let case = &cases[count];
        let (keygen_rnd, _) = kat_randomness::<KG_LEN, ENC_LEN>(case);
        let seed = common::seed(&keygen_rnd, P::MAX_SECURITY_STRENGTH);
        let (_, sk) = FrodoKEMSeedPrivateKey::<P>::from_seed(&seed).expect("keygen");
        let mut ct: [u8; CT_LEN] = case.bytes("ct").try_into().expect("ct length");
        for &(offset, mask) in places {
            ct[offset] ^= mask;
        }
        let ss = DecapsulatingKey::<(), CT_LEN, SS_LEN>::decaps(&sk, &ct, ()).expect("decaps");
        assert_eq!(hex::encode(ss.ref_to_bytes()), expected, "{file} count {count}: {label}");
        assert_ne!(
            ss.ref_to_bytes(),
            case.bytes("ss"),
            "{file} count {count}: {label} not rejected"
        );
        checked += 1;
    }
    let labels = if P::SALT_LEN > 0 { 9 } else { 8 };
    assert_eq!(checked, 3 * labels, "{file}: rows checked");
}

macro_rules! check_multi_for {
    ($p:ty, $file:expr) => {
        check_multi::<
            $p,
            { <$p as FrodoKEMParams>::KEYGEN_RND_LEN },
            { <$p as FrodoKEMParams>::ENCAPS_RND_LEN },
            { <$p as FrodoKEMParams>::CT_LEN },
            { <$p as FrodoKEMParams>::SS_LEN },
        >($file)
    };
}

macro_rules! check_for {
    ($p:ty, $file:expr) => {
        check::<
            $p,
            { <$p as FrodoKEMParams>::KEYGEN_RND_LEN },
            { <$p as FrodoKEMParams>::ENCAPS_RND_LEN },
            { <$p as FrodoKEMParams>::CT_LEN },
            { <$p as FrodoKEMParams>::SS_LEN },
        >($file)
    };
}

#[test]
fn frodokem976shake_rejects_as_java_does() {
    check_for!(FrodoKEM976SHAKEParams, "frodokem976shake.rsp");
}

#[test]
fn frodokem1344shake_rejects_as_java_does() {
    check_for!(FrodoKEM1344SHAKEParams, "frodokem1344shake.rsp");
}

#[test]
fn efrodokem976shake_rejects_as_java_does() {
    check_for!(eFrodoKEM976SHAKEParams, "efrodokem976shake.rsp");
}

#[test]
fn efrodokem1344shake_rejects_as_java_does() {
    check_for!(eFrodoKEM1344SHAKEParams, "efrodokem1344shake.rsp");
}

#[test]
fn frodokem976aes_rejects_as_java_does() {
    check_for!(FrodoKEM976AESParams, "frodokem976aes.rsp");
}

#[test]
fn frodokem1344aes_rejects_as_java_does() {
    check_for!(FrodoKEM1344AESParams, "frodokem1344aes.rsp");
}

#[test]
fn efrodokem976aes_rejects_as_java_does() {
    check_for!(eFrodoKEM976AESParams, "efrodokem976aes.rsp");
}

#[test]
fn efrodokem1344aes_rejects_as_java_does() {
    check_for!(eFrodoKEM1344AESParams, "efrodokem1344aes.rsp");
}

#[test]
fn frodokem976shake_multi_place_rejections_as_java_does() {
    check_multi_for!(FrodoKEM976SHAKEParams, "frodokem976shake.rsp");
}

#[test]
fn frodokem1344shake_multi_place_rejections_as_java_does() {
    check_multi_for!(FrodoKEM1344SHAKEParams, "frodokem1344shake.rsp");
}

#[test]
fn efrodokem976shake_multi_place_rejections_as_java_does() {
    check_multi_for!(eFrodoKEM976SHAKEParams, "efrodokem976shake.rsp");
}

#[test]
fn efrodokem1344shake_multi_place_rejections_as_java_does() {
    check_multi_for!(eFrodoKEM1344SHAKEParams, "efrodokem1344shake.rsp");
}

#[test]
fn frodokem976aes_multi_place_rejections_as_java_does() {
    check_multi_for!(FrodoKEM976AESParams, "frodokem976aes.rsp");
}

#[test]
fn frodokem1344aes_multi_place_rejections_as_java_does() {
    check_multi_for!(FrodoKEM1344AESParams, "frodokem1344aes.rsp");
}

#[test]
fn efrodokem976aes_multi_place_rejections_as_java_does() {
    check_multi_for!(eFrodoKEM976AESParams, "efrodokem976aes.rsp");
}

#[test]
fn efrodokem1344aes_multi_place_rejections_as_java_does() {
    check_multi_for!(eFrodoKEM1344AESParams, "efrodokem1344aes.rsp");
}
