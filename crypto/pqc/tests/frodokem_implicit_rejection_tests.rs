//! Implicit rejection in FrodoKEM decapsulation (Section 8.3, step 15): a tampered ciphertext must
//! decapsulate to the shared secret derived from the key's 𝑠, and to exactly the one bc-java
//! derives.
//!
//! The rows reach rejection by two paths:
//!
//! * mask `0x01`, bit 0 of the first byte of 𝑐1, of 𝑐2, and (FrodoKEM) of the salt. In 𝑐2 that adds
//!   2^8 to the first coefficient of C, and in 𝑐1 it adds 2^8 times an entry of S (at most 10 in
//!   magnitude) to a row of M; both are small against the 2^(𝐷−𝐵−1) that 𝐷𝑒𝑐𝑜𝑑𝑒 rounds away, so
//!   𝑢′ is expected to decode as it was encapsulated and the rejection to come from the comparison
//!   of B′‖C with B′′‖C′. The salt row changes 𝑠𝑒𝑒𝑑𝑆𝐸′ and 𝑘′ instead.
//! * mask `0x80`, bit 7 of the first byte of 𝑐2: the top bit of the first coefficient of C, which
//!   adds 2^15 to it and changes the 𝑢′ that decoding recovers, so the re-encryption is of a
//!   different message.
//!
//! The expected values come from bc-java at 27266c7ca6 (`FrodoKEMEngine.kem_dec`), by the program
//! `FrodoRejection.java` kept outside this repository (the AES rows from its `aes` mode): for the
//! first three cases of each `.rsp` file it decapsulates the file's `ct`, with the byte at the
//! given offset XORed with the mask, under the file's `sk`, and prints the shared secret. Its output
//! is bc-test-data's `pqc/crypto/frodo/rejection/bc-java-rejections.txt`
//! (`common::rejection_vectors`). A test whose data is not found fails.

mod common;

use bouncycastle_core::hex;
use bouncycastle_core::kem_key::DecapsulatingKey;
use bouncycastle_core::key_material::KeyMaterialTrait;
use bouncycastle_core::traits::PrivateKey;
use bouncycastle_core_test_framework::test_data_loaders::bc_test_data;
use bouncycastle_pqc::frodokem::{
    CiphertextLen, FrodoKEM976AESParams, FrodoKEM976SHAKEParams, FrodoKEM1344AESParams,
    FrodoKEM1344SHAKEParams, FrodoKEMParams, FrodoKEMPrivateKey, PrivateKeyLen, SharedSecretLen,
    eFrodoKEM976AESParams, eFrodoKEM976SHAKEParams, eFrodoKEM1344AESParams,
    eFrodoKEM1344SHAKEParams,
};
use common::parse_rsp;
use common::rejection_vectors::{java_multi_rejections, java_rejections, java_s_t_range};

fn check<P, const SK_LEN: usize, const CT_LEN: usize, const SS_LEN: usize>(file: &str)
where
    P: PrivateKeyLen<SK_LEN> + CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>,
{
    let contents = bc_test_data("pqc/crypto/frodo", file);
    let rows = java_rejections();
    let cases = parse_rsp(&contents);
    let mut checked = 0;
    for &(_, count, offset, mask, expected) in rows.iter().filter(|r| r.0 == file) {
        let case = &cases[count];
        assert_eq!(case.count, count);
        let sk = FrodoKEMPrivateKey::<P>::from_bytes(&case.bytes("sk")).expect("sk decodes");
        let mut ct: [u8; CT_LEN] = case.bytes("ct").try_into().expect("ct length");
        ct[offset] ^= mask;
        let ss = DecapsulatingKey::<(), CT_LEN, SS_LEN>::decaps(&sk, &ct, ()).expect("decaps");
        let ss = ss.ref_to_bytes();
        assert_eq!(
            hex::encode(ss),
            expected,
            "{file} count {count}: offset {offset}, mask {mask:#04x}"
        );
        assert_ne!(ss, case.bytes("ss"), "{file} count {count}: not rejected");
        checked += 1;
    }
    // Three cases, each with bit 0 of c1, of c2 and (where there is one) of the salt flipped, and
    // bit 7 of c2's first byte.
    let parts = if P::SALT_LEN > 0 { 4 } else { 3 };
    assert_eq!(checked, 3 * parts, "{file}: rows checked");
}

/// Runs the check for parameter set `$p`, taking every length from the set.
macro_rules! check_for {
    ($p:ty, $file:expr) => {
        check::<
            $p,
            { <$p as FrodoKEMParams>::SK_LEN },
            { <$p as FrodoKEMParams>::CT_LEN },
            { <$p as FrodoKEMParams>::SS_LEN },
        >($file)
    };
}

/// The rows of `bc-java-multi-rejections.txt` for `file`: several places tampered at once with
/// one mask (which a comparison that XORed differences would accept), and single places away
/// from byte 0.
fn check_multi<P, const SK_LEN: usize, const CT_LEN: usize, const SS_LEN: usize>(file: &str)
where
    P: PrivateKeyLen<SK_LEN> + CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>,
{
    let contents = bc_test_data("pqc/crypto/frodo", file);
    let rows = java_multi_rejections();
    let cases = parse_rsp(&contents);
    let mut checked = 0;
    for &(_, count, label, places, expected) in rows.iter().filter(|r| r.0 == file) {
        let case = &cases[count];
        let sk = FrodoKEMPrivateKey::<P>::from_bytes(&case.bytes("sk")).expect("sk decodes");
        let mut ct: [u8; CT_LEN] = case.bytes("ct").try_into().expect("ct length");
        for &(offset, mask) in places {
            ct[offset] ^= mask;
        }
        let ss = DecapsulatingKey::<(), CT_LEN, SS_LEN>::decaps(&sk, &ct, ()).expect("decaps");
        let ss = ss.ref_to_bytes();
        assert_eq!(hex::encode(ss), expected, "{file} count {count}: {label}");
        assert_ne!(ss, case.bytes("ss"), "{file} count {count}: {label} not rejected");
        checked += 1;
    }
    // Eight tamperings per case, and the salt's last byte where there is a salt.
    let labels = if P::SALT_LEN > 0 { 9 } else { 8 };
    assert_eq!(checked, 3 * labels, "{file}: rows checked");
}

/// The rows of `bc-java-s-t-range.txt` for `file`: the file's private key with S^T coefficients
/// outside the sampling range, which still loads, decapsulating the file's ciphertext as bc-java
/// does.
///
/// Any change to S^T moves M = C − B′S by B′Δ, with B′ uniform modulo 𝑞, so 𝑢′ changes and
/// decapsulation rejects implicitly, with the secret SHAKE(𝑐 ‖ 𝑠) that the unchanged 𝑠 and 𝑐
/// give: every row of a case has the same secret. So this pins agreement with bc-java on such
/// keys and that they load; it cannot observe the conversion of S^T's coefficients from `i16` to
/// residues modulo 𝑞, which the known-answer tests exercise, since about 38% of the genuine
/// S^T coefficients in the `.rsp` files are negative.
fn check_s_t_range<P, const SK_LEN: usize, const CT_LEN: usize, const SS_LEN: usize>(file: &str)
where
    P: PrivateKeyLen<SK_LEN> + CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>,
{
    let contents = bc_test_data("pqc/crypto/frodo", file);
    let rows = java_s_t_range();
    let cases = parse_rsp(&contents);
    let s_t = P::SEC_LEN + P::PK_LEN;
    let mut checked = 0;
    for &(_, count, coeffs, expected) in rows.iter().filter(|r| r.0 == file) {
        let case = &cases[count];
        let mut sk_bytes = case.bytes("sk");
        for &(index, value) in coeffs {
            sk_bytes[s_t + 2 * index..s_t + 2 * index + 2].copy_from_slice(&value.to_le_bytes());
        }
        let sk = FrodoKEMPrivateKey::<P>::from_bytes(&sk_bytes).expect("an out-of-range S^T loads");
        let ct: [u8; CT_LEN] = case.bytes("ct").try_into().expect("ct length");
        let ss = DecapsulatingKey::<(), CT_LEN, SS_LEN>::decaps(&sk, &ct, ()).expect("decaps");
        assert_eq!(hex::encode(ss.ref_to_bytes()), expected, "{file} count {count}: {coeffs:?}");
        checked += 1;
    }
    assert_eq!(checked, 12, "{file}: rows checked");
}

macro_rules! check_multi_for {
    ($f:ident, $p:ty, $file:expr) => {
        $f::<
            $p,
            { <$p as FrodoKEMParams>::SK_LEN },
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
    check_multi_for!(check_multi, FrodoKEM976SHAKEParams, "frodokem976shake.rsp");
}

#[test]
fn frodokem976shake_out_of_range_s_t_as_java_does() {
    check_multi_for!(check_s_t_range, FrodoKEM976SHAKEParams, "frodokem976shake.rsp");
}

#[test]
fn frodokem1344shake_multi_place_rejections_as_java_does() {
    check_multi_for!(check_multi, FrodoKEM1344SHAKEParams, "frodokem1344shake.rsp");
}

#[test]
fn frodokem1344shake_out_of_range_s_t_as_java_does() {
    check_multi_for!(check_s_t_range, FrodoKEM1344SHAKEParams, "frodokem1344shake.rsp");
}

#[test]
fn efrodokem976shake_multi_place_rejections_as_java_does() {
    check_multi_for!(check_multi, eFrodoKEM976SHAKEParams, "efrodokem976shake.rsp");
}

#[test]
fn efrodokem976shake_out_of_range_s_t_as_java_does() {
    check_multi_for!(check_s_t_range, eFrodoKEM976SHAKEParams, "efrodokem976shake.rsp");
}

#[test]
fn efrodokem1344shake_multi_place_rejections_as_java_does() {
    check_multi_for!(check_multi, eFrodoKEM1344SHAKEParams, "efrodokem1344shake.rsp");
}

#[test]
fn efrodokem1344shake_out_of_range_s_t_as_java_does() {
    check_multi_for!(check_s_t_range, eFrodoKEM1344SHAKEParams, "efrodokem1344shake.rsp");
}

#[test]
fn frodokem976aes_multi_place_rejections_as_java_does() {
    check_multi_for!(check_multi, FrodoKEM976AESParams, "frodokem976aes.rsp");
}

#[test]
fn frodokem976aes_out_of_range_s_t_as_java_does() {
    check_multi_for!(check_s_t_range, FrodoKEM976AESParams, "frodokem976aes.rsp");
}

#[test]
fn frodokem1344aes_multi_place_rejections_as_java_does() {
    check_multi_for!(check_multi, FrodoKEM1344AESParams, "frodokem1344aes.rsp");
}

#[test]
fn frodokem1344aes_out_of_range_s_t_as_java_does() {
    check_multi_for!(check_s_t_range, FrodoKEM1344AESParams, "frodokem1344aes.rsp");
}

#[test]
fn efrodokem976aes_multi_place_rejections_as_java_does() {
    check_multi_for!(check_multi, eFrodoKEM976AESParams, "efrodokem976aes.rsp");
}

#[test]
fn efrodokem976aes_out_of_range_s_t_as_java_does() {
    check_multi_for!(check_s_t_range, eFrodoKEM976AESParams, "efrodokem976aes.rsp");
}

#[test]
fn efrodokem1344aes_multi_place_rejections_as_java_does() {
    check_multi_for!(check_multi, eFrodoKEM1344AESParams, "efrodokem1344aes.rsp");
}

#[test]
fn efrodokem1344aes_out_of_range_s_t_as_java_does() {
    check_multi_for!(check_s_t_range, eFrodoKEM1344AESParams, "efrodokem1344aes.rsp");
}
