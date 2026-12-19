//! Both FrodoKEM modules against the reference implementation's C and Python, as recorded in
//! bc-test-data's `pqc/crypto/frodo/rejection/reference-witness.txt` (whose header says what the
//! witnesses are; `common::rejection_vectors` reads it): every row's shared secret, and its acceptance as far as the secret shows it. A row the reference rejected
//! must give the implicit-rejection secret SHAKE256(𝑐 ‖ 𝑠, 𝑙𝑒𝑛𝑠𝑒𝑐) (Section 8.3, steps 15 and 16) and
//! not the case's own; a row it accepted must not give the rejection secret, and with the case's
//! own ciphertext must give the case's `ss`. The rows that repeat `bc-java-rejections.txt` must
//! agree with it too, and the rows' shape is checked (where each kind of row changes the key and
//! the ciphertext, and that no two rows are alike). Rows with a changed private key run on the
//! standard module only, the low-memory module holding its key as a seed.
//!
//! A test whose data is not found fails.

mod common;

use bouncycastle_core::hex;
use bouncycastle_core::kem_key::DecapsulatingKey;
use bouncycastle_core::key_material::KeyMaterialTrait;
use bouncycastle_core::traits::{Hash, KeyPairFromSeed, PrivateKey, XOF, XOFSqueezer};
use bouncycastle_core_test_framework::test_data_loaders::bc_test_data;
use bouncycastle_digest::sha3::SHAKE256;
use bouncycastle_pqc::frodokem::{
    CiphertextLen, EncapsRandomnessLen, FrodoKEM976AESParams, FrodoKEM976SHAKEParams,
    FrodoKEM1344AESParams, FrodoKEM1344SHAKEParams, FrodoKEMParams, KeyGenRandomnessLen,
    PrivateKeyLen, SharedSecretLen, eFrodoKEM976AESParams, eFrodoKEM976SHAKEParams,
    eFrodoKEM1344AESParams, eFrodoKEM1344SHAKEParams,
};
use bouncycastle_pqc::{frodokem, frodokem_lowmemory};
use common::rejection_vectors::{
    Kind, Row, WITNESS_ROWS_PER_SET, java_rejections, reference_witness,
};
use common::{kat_randomness, parse_rsp};

/// SHAKE256(𝑐 ‖ 𝑠, 𝑙𝑒𝑛𝑠𝑒𝑐), the secret of a rejected ciphertext.
fn rejection_secret(ct: &[u8], s: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; s.len()];
    let mut h = SHAKE256::new();
    h.do_update(ct);
    h.do_update(s);
    h.into_squeezer().do_output_out(&mut out);
    out
}

fn check<
    P,
    const SK_LEN: usize,
    const CT_LEN: usize,
    const SS_LEN: usize,
    const KG_LEN: usize,
    const ENC_LEN: usize,
>(
    file: &str,
) where
    P: PrivateKeyLen<SK_LEN>
        + CiphertextLen<CT_LEN>
        + SharedSecretLen<SS_LEN>
        + KeyGenRandomnessLen<KG_LEN>
        + EncapsRandomnessLen<ENC_LEN>,
{
    let (witness, java) = (reference_witness(), java_rejections());
    let rows: Vec<_> = witness.iter().filter(|r| r.0 == file).collect();
    let java: Vec<_> = java.iter().filter(|r| r.0 == file).collect();

    // The rows' shape: cases, offsets and masks where each kind puts them,
    // each KeyCt row after the Key row of its key change, and no two rows alike.
    let s_t = P::SEC_LEN + P::PK_LEN..SK_LEN - P::SEC_LEN;
    let mut previous: Option<Row> = None;
    for (i, &&row) in rows.iter().enumerate() {
        let (_, kind, count, sk_offset, sk_mask, ct_offset, ct_mask, _, _) = row;
        let at = format!("{file} row {i} ({kind:?})");
        assert!(count < 3, "{at}: case {count}");
        match kind {
            Kind::Key | Kind::KeyCt => {
                assert!(
                    s_t.contains(&sk_offset),
                    "{at}: private-key offset {sk_offset} not in S^T"
                );
                assert_ne!(sk_mask, 0, "{at}: no change to the key");
            }
            _ => assert_eq!((sk_offset, sk_mask), (0, 0), "{at}: a change to the key"),
        }
        match kind {
            Kind::Java | Kind::Edge | Kind::Seeded => {
                assert!(ct_offset < CT_LEN, "{at}: ciphertext offset {ct_offset}");
                assert_ne!(ct_mask, 0, "{at}: no change to the ciphertext");
            }
            Kind::Control | Kind::Key => {
                assert_eq!((ct_offset, ct_mask), (0, 0), "{at}: a change to the ciphertext")
            }
            Kind::KeyCt => {
                let key = previous.filter(|p| p.1 == Kind::Key);
                let key = key.unwrap_or_else(|| panic!("{at}: not after a Key row"));
                assert_eq!((key.2, key.3, key.4), (count, sk_offset, sk_mask), "{at}: its key");
                assert!(ct_offset < CT_LEN && ct_mask != 0, "{at}: no change to the ciphertext");
            }
        }
        let place = |r: &Row| (r.2, r.3, r.4, r.5, r.6);
        assert!(rows[..i].iter().all(|r| place(r) != place(&row)), "{at}: repeats an earlier row");
        previous = Some(row);
    }

    // The exact rows of each kind.
    let edges = if P::SALT_LEN > 0 { 6 } else { 4 };
    let count = |kind| rows.iter().filter(|r| r.1 == kind).count();
    assert_eq!(rows.len(), WITNESS_ROWS_PER_SET, "{file}: rows");
    assert_eq!(count(Kind::Java), java.len(), "{file}: Java rows");
    assert_eq!(count(Kind::Edge), edges, "{file}: edge rows");
    assert_eq!(count(Kind::Seeded), 64 - java.len() - edges, "{file}: seeded rows");
    assert_eq!(count(Kind::Control), 3, "{file}: controls");
    assert_eq!(count(Kind::Key), 8, "{file}: changed keys");
    assert_eq!(count(Kind::KeyCt), 8, "{file}: changed keys with a changed ciphertext");

    let contents = bc_test_data("pqc/crypto/frodo", file);
    let cases = parse_rsp(&contents);

    // The low-memory module's key for each case: its seed, drawn as the file's key pair was.
    let low: Vec<_> = cases[..3]
        .iter()
        .map(|case| {
            let (keygen_rnd, _) = kat_randomness::<KG_LEN, ENC_LEN>(case);
            let seed = common::seed(&keygen_rnd, P::MAX_SECURITY_STRENGTH);
            frodokem_lowmemory::FrodoKEMSeedPrivateKey::<P>::from_seed(&seed).unwrap().1
        })
        .collect();

    let mut java_matched = 0;
    for &&(_, kind, count, sk_offset, sk_mask, ct_offset, ct_mask, accepted, expected) in &rows {
        let row = format!(
            "{file} {kind:?} count {count}: sk {sk_offset}^{sk_mask:#04x}, ct {ct_offset}^{ct_mask:#04x}"
        );
        let case = &cases[count];
        let mut sk_bytes = case.bytes("sk");
        sk_bytes[sk_offset] ^= sk_mask;
        let mut ct: [u8; CT_LEN] = case.bytes("ct").try_into().expect("ct length");
        ct[ct_offset] ^= ct_mask;

        let sk = frodokem::FrodoKEMPrivateKey::<P>::from_bytes(&sk_bytes).expect("sk decodes");
        let ss = DecapsulatingKey::<(), CT_LEN, SS_LEN>::decaps(&sk, &ct, ()).expect("decaps");
        let ss = ss.ref_to_bytes();
        assert_eq!(hex::encode(ss), expected, "{row}: standard module");
        if sk_mask == 0 {
            let low_ss = DecapsulatingKey::<(), CT_LEN, SS_LEN>::decaps(&low[count], &ct, ())
                .expect("decaps");
            assert_eq!(hex::encode(low_ss.ref_to_bytes()), expected, "{row}: low-memory module");
        } else {
            assert!(matches!(kind, Kind::Key | Kind::KeyCt), "{row}: a changed key");
        }

        let rejected = rejection_secret(&ct, &sk_bytes[..SS_LEN]);
        if accepted {
            assert_ne!(ss, rejected, "{row}: accepted, but the rejection secret");
            if ct_mask == 0 {
                assert_eq!(ss, case.bytes("ss"), "{row}: accepted, but not the case's ss");
            }
        } else {
            assert_eq!(ss, rejected, "{row}: rejected, but not the rejection secret");
            assert_ne!(ss, case.bytes("ss"), "{row}: rejected, but the case's ss");
        }
        if kind == Kind::Control {
            assert!(accepted && ct_mask == 0 && sk_mask == 0, "{row}: a control");
        }
        if kind == Kind::Java {
            let j = java
                .iter()
                .find(|j| (j.1, j.2, j.3) == (count, ct_offset, ct_mask))
                .unwrap_or_else(|| panic!("{row}: not in bc-java-rejections.txt"));
            assert_eq!(j.4, expected, "{row}: the Java row's secret");
            java_matched += 1;
        }
    }
    assert_eq!(java_matched, java.len(), "{file}: every Java row repeated");
}

macro_rules! check_for {
    ($p:ty, $file:expr) => {
        check::<
            $p,
            { <$p as FrodoKEMParams>::SK_LEN },
            { <$p as FrodoKEMParams>::CT_LEN },
            { <$p as FrodoKEMParams>::SS_LEN },
            { <$p as FrodoKEMParams>::KEYGEN_RND_LEN },
            { <$p as FrodoKEMParams>::ENCAPS_RND_LEN },
        >($file)
    };
}

#[test]
fn the_table_holds_every_parameter_set() {
    let witness = reference_witness();
    for set in ["frodokem976", "frodokem1344", "efrodokem976", "efrodokem1344"] {
        for generator in ["shake", "aes"] {
            let file = format!("{set}{generator}.rsp");
            let rows = witness.iter().filter(|r| r.0 == file).count();
            assert_eq!(rows, WITNESS_ROWS_PER_SET, "{file}: rows");
        }
    }
}

#[test]
fn frodokem976shake_matches_the_reference() {
    check_for!(FrodoKEM976SHAKEParams, "frodokem976shake.rsp");
}

#[test]
fn frodokem1344shake_matches_the_reference() {
    check_for!(FrodoKEM1344SHAKEParams, "frodokem1344shake.rsp");
}

#[test]
fn efrodokem976shake_matches_the_reference() {
    check_for!(eFrodoKEM976SHAKEParams, "efrodokem976shake.rsp");
}

#[test]
fn efrodokem1344shake_matches_the_reference() {
    check_for!(eFrodoKEM1344SHAKEParams, "efrodokem1344shake.rsp");
}

#[test]
fn frodokem976aes_matches_the_reference() {
    check_for!(FrodoKEM976AESParams, "frodokem976aes.rsp");
}

#[test]
fn frodokem1344aes_matches_the_reference() {
    check_for!(FrodoKEM1344AESParams, "frodokem1344aes.rsp");
}

#[test]
fn efrodokem976aes_matches_the_reference() {
    check_for!(eFrodoKEM976AESParams, "efrodokem976aes.rsp");
}

#[test]
fn efrodokem1344aes_matches_the_reference() {
    check_for!(eFrodoKEM1344AESParams, "efrodokem1344aes.rsp");
}
