//! A public key has no filled check (the modules' Security Considerations): the zeroized key, and
//! `PK_LEN` zero bytes decoded, are the same public key, and it encapsulates, in both forms. One
//! set of each size.

use bouncycastle_core::kem_key::EncapsulatingKey;
use bouncycastle_core::key_material::KeyMaterial;
use bouncycastle_core::traits::PublicKey;
use bouncycastle_pqc::frodokem::{
    CiphertextLen, FRODOKEM976_CT_LEN, FRODOKEM976_PK_LEN, FRODOKEM976_SS_LEN, FRODOKEM1344_CT_LEN,
    FRODOKEM1344_PK_LEN, FRODOKEM1344_SS_LEN, FrodoKEM976SHAKEParams, FrodoKEM1344SHAKEParams,
    PublicKeyLen, SharedSecretLen,
};
use bouncycastle_pqc::{frodokem, frodokem_lowmemory};
use bouncycastle_rng::HashDRBG_SHA512;

fn check<P, const PK_LEN: usize, const CT_LEN: usize, const SS_LEN: usize>()
where
    P: PublicKeyLen<PK_LEN> + CiphertextLen<CT_LEN> + SharedSecretLen<SS_LEN>,
{
    let mut rng = HashDRBG_SHA512::new_from_os();
    let zeros = [0u8; PK_LEN];

    let zeroized = frodokem::FrodoKEMPublicKey::<P>::zeroized();
    let decoded = frodokem::FrodoKEMPublicKey::<P>::from_bytes(&zeros).unwrap();
    assert!(zeroized == decoded, "standard: zeroized and decoded zeros differ");
    let (_, _): ([u8; CT_LEN], KeyMaterial<SS_LEN>) = zeroized.encaps(&mut rng, ()).unwrap();
    let (_, _): ([u8; CT_LEN], KeyMaterial<SS_LEN>) = decoded.encaps(&mut rng, ()).unwrap();

    let zeroized = frodokem_lowmemory::FrodoKEMPublicKey::<P>::zeroized();
    let decoded = frodokem_lowmemory::FrodoKEMPublicKey::<P>::from_bytes(&zeros).unwrap();
    assert!(zeroized == decoded, "low-memory: zeroized and decoded zeros differ");
    let (_, _): ([u8; CT_LEN], KeyMaterial<SS_LEN>) = zeroized.encaps(&mut rng, ()).unwrap();
    let (_, _): ([u8; CT_LEN], KeyMaterial<SS_LEN>) = decoded.encaps(&mut rng, ()).unwrap();
}

#[test]
fn an_all_zero_frodokem976_public_key_encapsulates() {
    check::<FrodoKEM976SHAKEParams, FRODOKEM976_PK_LEN, FRODOKEM976_CT_LEN, FRODOKEM976_SS_LEN>();
}

#[test]
fn an_all_zero_frodokem1344_public_key_encapsulates() {
    type P = FrodoKEM1344SHAKEParams;
    check::<P, FRODOKEM1344_PK_LEN, FRODOKEM1344_CT_LEN, FRODOKEM1344_SS_LEN>();
}
