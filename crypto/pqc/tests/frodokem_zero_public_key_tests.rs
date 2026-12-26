//! A public key has no filled check (the modules' Security Considerations): the zeroized key, and
//! `PK_LEN` zero bytes decoded, are the same public key, and it encapsulates, in both forms, to
//! the same ciphertext and secret from the same randomness. The zeroized key holds no hash of
//! itself and shows `no key`; the decoded one shows its identifier. One set of each size.

use bouncycastle_core::kem_key::EncapsulatingKey;
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::traits::PublicKey;
use bouncycastle_pqc::frodokem::{
    CiphertextLen, EncapsRandomnessLen, FRODOKEM976_CT_LEN, FRODOKEM976_PK_LEN, FRODOKEM976_SS_LEN,
    FRODOKEM1344_CT_LEN, FRODOKEM1344_PK_LEN, FRODOKEM1344_SS_LEN, FrodoKEM976SHAKEParams,
    FrodoKEM1344SHAKEParams, PublicKeyLen, SharedSecretLen,
};
use bouncycastle_pqc::{frodokem, frodokem_lowmemory};
use bouncycastle_rng::HashDRBG_SHA512;

fn check<P, const PK_LEN: usize, const RND_LEN: usize, const CT_LEN: usize, const SS_LEN: usize>()
where
    P: PublicKeyLen<PK_LEN>
        + EncapsRandomnessLen<RND_LEN>
        + CiphertextLen<CT_LEN>
        + SharedSecretLen<SS_LEN>,
{
    use frodokem::hazmat::EncapsWithRandomness;
    use frodokem_lowmemory::hazmat::EncapsWithRandomness as LowEncaps;
    let u = KeyMaterial::<RND_LEN>::from_bytes_as_type(&[0x5Au8; RND_LEN], KeyType::Seed).unwrap();
    let mut rng = HashDRBG_SHA512::new_from_os();
    let zeros = [0u8; PK_LEN];

    let zeroized = frodokem::FrodoKEMPublicKey::<P>::zeroized();
    let decoded = frodokem::FrodoKEMPublicKey::<P>::from_bytes(&zeros).unwrap();
    assert!(zeroized == decoded, "standard: zeroized and decoded zeros differ");
    let of_zeroized: ([u8; CT_LEN], KeyMaterial<SS_LEN>) =
        EncapsWithRandomness::encaps_with_randomness(&zeroized, &u).unwrap();
    let of_decoded: ([u8; CT_LEN], KeyMaterial<SS_LEN>) =
        EncapsWithRandomness::encaps_with_randomness(&decoded, &u).unwrap();
    assert!(of_zeroized == of_decoded, "standard: the two encapsulate differently");
    let standard = of_decoded;
    assert!(format!("{zeroized:?}").ends_with("(no key)"));
    assert!(!format!("{decoded:?}").ends_with("(no key)"));
    let (_, _): ([u8; CT_LEN], KeyMaterial<SS_LEN>) = zeroized.encaps(&mut rng, ()).unwrap();
    let (_, _): ([u8; CT_LEN], KeyMaterial<SS_LEN>) = decoded.encaps(&mut rng, ()).unwrap();

    let zeroized = frodokem_lowmemory::FrodoKEMPublicKey::<P>::zeroized();
    let decoded = frodokem_lowmemory::FrodoKEMPublicKey::<P>::from_bytes(&zeros).unwrap();
    assert!(zeroized == decoded, "low-memory: zeroized and decoded zeros differ");
    let of_zeroized: ([u8; CT_LEN], KeyMaterial<SS_LEN>) =
        LowEncaps::encaps_with_randomness(&zeroized, &u).unwrap();
    let of_decoded: ([u8; CT_LEN], KeyMaterial<SS_LEN>) =
        LowEncaps::encaps_with_randomness(&decoded, &u).unwrap();
    assert!(of_zeroized == of_decoded, "low-memory: the two encapsulate differently");
    assert!(of_decoded == standard, "the two forms encapsulate differently");
    assert!(format!("{zeroized:?}").ends_with("(no key)"));
    assert!(!format!("{decoded:?}").ends_with("(no key)"));
    let (_, _): ([u8; CT_LEN], KeyMaterial<SS_LEN>) = zeroized.encaps(&mut rng, ()).unwrap();
    let (_, _): ([u8; CT_LEN], KeyMaterial<SS_LEN>) = decoded.encaps(&mut rng, ()).unwrap();
}

#[test]
fn an_all_zero_frodokem976_public_key_encapsulates() {
    type P = FrodoKEM976SHAKEParams;
    check::<P, FRODOKEM976_PK_LEN, 72, FRODOKEM976_CT_LEN, FRODOKEM976_SS_LEN>();
}

#[test]
fn an_all_zero_frodokem1344_public_key_encapsulates() {
    type P = FrodoKEM1344SHAKEParams;
    check::<P, FRODOKEM1344_PK_LEN, 96, FRODOKEM1344_CT_LEN, FRODOKEM1344_SS_LEN>();
}
