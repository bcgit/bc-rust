//! The password minimum of `bouncycastle-digest`'s `fips` feature as the proofs of CMC meet it: a
//! shared secret of fewer than 14 octets makes neither an identity proof nor a POP link, however
//! long the public identifier that is hashed after it, and a proof made elsewhere is still verified.

use bouncycastle_core::errors::{KDFError, KeyMaterialError};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{Config, Null, oid};
use bouncycastle_pkix::cmc::{
    BodyPartID, CMCError, PKIData, PKIDataBuilder, POP_LINK_SCRATCH_LEN, PopLink,
    PopLinkAlgorithms, ProofHash, ProofVerifier, SharedSecret,
};
use bouncycastle_pkix::cms::CMSError;
use bouncycastle_rng::DefaultRNG;

const THIRTEEN: &[u8] = b"a secret 13 o";
const FOURTEEN: &[u8] = b"a secret 14 oc";

/// A request with an identity proof by "client-17" under [`THIRTEEN`] with SHA-256, as Python's
/// `hashlib` and `hmac` compute it.
const UNDER_THIRTEEN: &str = concat!(
    "308188306c301a02010206082b06010505070702310b0c09636c69656e742d3137304e02010306082b060105",
    "05070722313f303d300b0609608648016503040201300c06082a864886f70d020905000420cc07d540d3a66d",
    "a60544f9dbecc63ef007f7181d2fb354d5697275ed9bfaec303014a212020101060b2b0601040181b01a8767",
    "01050030003000",
);

/// A CRMF request without a proof of possession, whose POP link witness is made under [`THIRTEEN`]
/// with PBKDF2 and HMAC-SHA-256, from the same.
const LINK_UNDER_THIRTEEN: &str = concat!(
    "3081da3053305102010106082b06010505070716314204400707070707070707070707070707070707070707",
    "0707070707070707070707070707070707070707070707070707070707070707070707070707070707070707",
    "307fa17d307b02010930003074307206082b060105050707213066303406092a864886f70d01050c30270410",
    "42424242424242424242424242424242020200c8020120300c06082a864886f70d02090500300c06082a8648",
    "86f70d020905000420c54d7968ebe7208c336ef25c97f1b907dc4ad8e3ba9f5e343e1724104dbd8c3a300030",
    "00",
);

/// The same with the `prf` absent, which is HMAC-SHA-1.
const SHA1_LINK_UNDER_THIRTEEN: &str = concat!(
    "3081cc3053305102010106082b06010505070716314204400707070707070707070707070707070707070707",
    "0707070707070707070707070707070707070707070707070707070707070707070707070707070707070707",
    "3071a16f306d02010930003066306406082b060105050707213058302606092a864886f70d01050c30190410",
    "42424242424242424242424242424242020200c8020120300c06082a864886f70d02090500042047e6427c4d",
    "2e13be6502421d39fdc076b36810331da24661fb33553f003c8cfd30003000",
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
fn a_short_secret_makes_no_proof() {
    let mut rng = DefaultRNG::default();
    for identifier in ["", "client-17", "an identifier of more than fourteen octets"] {
        let short = SharedSecret::new(identifier, THIRTEEN).unwrap();
        let long = SharedSecret::new(identifier, FOURTEEN).unwrap();
        let hash = PopLinkAlgorithms::new(ProofHash::SHA256);
        for algorithms in [
            hash,
            hash.with_identifier_in_key(),
            hash.with_pbkdf2(1000),
            hash.with_pbkdf2(1000).with_identifier_in_key(),
        ] {
            let mut scratch = [0; POP_LINK_SCRATCH_LEN];
            assert!(refused(&PopLink::from_rng(&short, &algorithms, &mut rng, &mut scratch)));
            PopLink::from_rng(&long, &algorithms, &mut rng, &mut scratch).unwrap();
        }
        let mut scratch = [0; 256];
        let mut builder = PKIDataBuilder::new(&mut scratch);
        builder.add_other_request(&oid!("1.3.6.1.4.1.22554.999.1"), &Null).unwrap();
        assert!(refused(&builder.add_identity_proof(&short, ProofHash::SHA256)));
        builder.add_identity_proof(&long, ProofHash::SHA256).unwrap();
    }
}

#[test]
fn a_proof_under_a_short_secret_verifies() {
    let message = bouncycastle_core::hex::decode(UNDER_THIRTEEN).unwrap();
    let message = PKIData::from_ber_with(&message, &Config::DER).unwrap();
    let secret = SharedSecret::new("client-17", THIRTEEN).unwrap();
    let proved = ProofVerifier::new(&secret).verify_allow_no_pop_links(&message).unwrap();
    assert_eq!(proved.identifier(), "client-17");
    let wrong = SharedSecret::new("client-17", FOURTEEN).unwrap();
    assert_eq!(
        ProofVerifier::new(&wrong).verify_allow_no_pop_links(&message).map(drop),
        Err(CMCError::IdentityProofRefused)
    );
}

#[test]
fn a_link_by_pbkdf2_under_a_short_secret_verifies() {
    let secret = SharedSecret::new("client-17", THIRTEEN).unwrap();
    let wrong = SharedSecret::new("client-17", b"a secret 13 O").unwrap();
    for message in [LINK_UNDER_THIRTEEN, SHA1_LINK_UNDER_THIRTEEN] {
        let message = bouncycastle_core::hex::decode(message).unwrap();
        let message = PKIData::from_ber_with(&message, &Config::DER).unwrap();
        let verify =
            |secret| ProofVerifier::new(secret).allow_pbkdf2_with_sha1().verify_pop_links(&message);
        assert_eq!(verify(&secret), Ok(()));
        assert_eq!(verify(&wrong), Err(CMCError::PopLinkWitnessRefused(BodyPartID(9))));
    }
}
