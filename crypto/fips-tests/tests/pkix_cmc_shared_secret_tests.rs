//! The password minimum of `bouncycastle-digest`'s `fips` feature as `bouncycastle-pkix`'s CMC
//! shared secrets meet it: a secret of fewer than 14 octets makes no message, however long the
//! public identifier that is hashed in front of it, and one made elsewhere is still verified.

use bouncycastle_core::errors::{KDFError, KeyMaterialError};
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::cmc::{CMCError, SharedSecret, SharedSecretRequest};
use bouncycastle_pkix::cms::{CMSError, ContentInfo};

const THIRTEEN: &[u8] = b"a secret 13 o";
const FOURTEEN: &[u8] = b"a secret 14 oc";

/// A request with the identification "client-17" under [`THIRTEEN`], made by `pkix` without the
/// `fips` feature: the AES key wrap under 1000 iterations of PBKDF2.
const UNDER_THIRTEEN: &str = concat!(
    "30820177060b2a864886f70d0109100102a0820166308201620201003172a370020100a03406092a864886f7",
    "0d01050c3027041001010101010101010101010101010101020203e8020110300c06082a864886f70d020905",
    "00300b060960864801650304010504285dbace4de457fc9596f4f86a248958a0fdf87290e2200035f8630fd9",
    "2c43700873ebaf7228ad4325300c06082a864886f70d02090500a10b0609608648016503040201303406082b",
    "06010505070c02a02804263024301c301a02010106082b06010505070702310b0c09636c69656e742d313730",
    "0030003000a276301706092a864886f70d010903310a06082b06010505070c02302a06092a864886f70d0109",
    "34311d301b300b0609608648016503040201a20c06082a864886f70d02090500302f06092a864886f70d0109",
    "0431220420304ba67420754d73cfa593a97105358127bbc50359e2adcee61c5a91212adbac042008ddaf94ab",
    "fa3ff52156c98538a09726da3589afe79ac367010540c6e7e5c8a7",
);

fn refused<T>(result: &Result<T, CMCError>) -> bool {
    matches!(
        result,
        Err(CMCError::CMS(CMSError::PKIX(PKIXError::KDF(KDFError::KeyMaterialError(
            KeyMaterialError::SecurityStrength(_)
        )))))
    )
}

#[test]
fn a_short_secret_makes_no_message() {
    for identifier in ["", "client-17", "an identifier of more than fourteen octets"] {
        let mut scratch = [0u8; 64];
        let short = SharedSecret::new(identifier, THIRTEEN).unwrap();
        let salt = [7; 16];
        assert!(refused(&short.aes_key_wrapper::<SHA256, 16>(&salt, 1000, &mut scratch).map(drop)));
        assert!(refused(
            &short.pwri_kek_key_wrapper::<SHA256, 32>(&salt, 1000, &mut scratch).map(drop)
        ));
        let long = SharedSecret::new(identifier, FOURTEEN).unwrap();
        assert!(long.aes_key_wrapper::<SHA256, 16>(&salt, 1000, &mut scratch).is_ok());
        assert!(long.pwri_kek_key_wrapper::<SHA256, 32>(&salt, 1000, &mut scratch).is_ok());
    }
}

#[test]
fn a_message_under_a_short_secret_verifies() {
    let message = bouncycastle_core::hex::decode(UNDER_THIRTEEN).unwrap();
    let info = ContentInfo::from_ber(&message, &mut []).unwrap();
    let data = info.authenticated_data().unwrap();
    let secret = SharedSecret::new("client-17", THIRTEEN).unwrap();
    let verified = SharedSecretRequest::verify(&data, &secret).unwrap();
    assert_eq!(verified.pki_data().unwrap().control_sequence.len(), 1);
    let wrong = SharedSecret::new("client-17", FOURTEEN).unwrap();
    assert!(SharedSecretRequest::verify(&data, &wrong).is_err());
}
