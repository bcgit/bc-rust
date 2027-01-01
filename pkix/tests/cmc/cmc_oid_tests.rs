//! The object identifiers of RFC 10002, arc by arc, and the errors' text.

use bouncycastle_core::errors::RNGError;
use bouncycastle_pkix::asn1::{Error as Asn1Error, ErrorKind, ValueError};
use bouncycastle_pkix::cmc::{BodyPartID, CMCError, oid};

/// RFC 10002 Appendix A.1, with `id-pkix` 1.3.6.1.5.5.7, `id-cmc ::= { id-pkix 7 }` and
/// `id-cct ::= { id-pkix 12 }`.
#[test]
fn the_identifiers_are_the_modules() {
    // id-cct 2
    assert_eq!(oid::ID_CCT_PKI_DATA.to_string(), "1.3.6.1.5.5.7.12.2");
    // id-cct 3
    assert_eq!(oid::ID_CCT_PKI_RESPONSE.to_string(), "1.3.6.1.5.5.7.12.3");
    // id-cmc 1
    assert_eq!(oid::ID_CMC_STATUS_INFO.to_string(), "1.3.6.1.5.5.7.7.1");
    // id-cmc 2
    assert_eq!(oid::ID_CMC_IDENTIFICATION.to_string(), "1.3.6.1.5.5.7.7.2");
    // id-cmc 3
    assert_eq!(oid::ID_CMC_IDENTITY_PROOF.to_string(), "1.3.6.1.5.5.7.7.3");
    // id-cmc 4
    assert_eq!(oid::ID_CMC_DATA_RETURN.to_string(), "1.3.6.1.5.5.7.7.4");
    // id-cmc 5
    assert_eq!(oid::ID_CMC_TRANSACTION_ID.to_string(), "1.3.6.1.5.5.7.7.5");
    // id-cmc 6
    assert_eq!(oid::ID_CMC_SENDER_NONCE.to_string(), "1.3.6.1.5.5.7.7.6");
    // id-cmc 7
    assert_eq!(oid::ID_CMC_RECIPIENT_NONCE.to_string(), "1.3.6.1.5.5.7.7.7");
    // id-cmc 8
    assert_eq!(oid::ID_CMC_ADD_EXTENSIONS.to_string(), "1.3.6.1.5.5.7.7.8");
    // id-cmc 9
    assert_eq!(oid::ID_CMC_ENCRYPTED_POP.to_string(), "1.3.6.1.5.5.7.7.9");
    // id-cmc 10
    assert_eq!(oid::ID_CMC_DECRYPTED_POP.to_string(), "1.3.6.1.5.5.7.7.10");
    // id-cmc 11
    assert_eq!(oid::ID_CMC_LRA_POP_WITNESS.to_string(), "1.3.6.1.5.5.7.7.11");
    // id-cmc 15
    assert_eq!(oid::ID_CMC_GET_CERT.to_string(), "1.3.6.1.5.5.7.7.15");
    // id-cmc 16
    assert_eq!(oid::ID_CMC_GET_CRL.to_string(), "1.3.6.1.5.5.7.7.16");
    // id-cmc 17
    assert_eq!(oid::ID_CMC_REVOKE_REQUEST.to_string(), "1.3.6.1.5.5.7.7.17");
    // id-cmc 18
    assert_eq!(oid::ID_CMC_REG_INFO.to_string(), "1.3.6.1.5.5.7.7.18");
    // id-cmc 19
    assert_eq!(oid::ID_CMC_RESPONSE_INFO.to_string(), "1.3.6.1.5.5.7.7.19");
    // id-cmc 21
    assert_eq!(oid::ID_CMC_QUERY_PENDING.to_string(), "1.3.6.1.5.5.7.7.21");
    // id-cmc 22
    assert_eq!(oid::ID_CMC_POP_LINK_RANDOM.to_string(), "1.3.6.1.5.5.7.7.22");
    // id-cmc 23
    assert_eq!(oid::ID_CMC_POP_LINK_WITNESS.to_string(), "1.3.6.1.5.5.7.7.23");
    // id-cmc 24
    assert_eq!(oid::ID_CMC_CONFIRM_CERT_ACCEPTANCE.to_string(), "1.3.6.1.5.5.7.7.24");
    // id-cmc 25
    assert_eq!(oid::ID_CMC_STATUS_INFO_V2.to_string(), "1.3.6.1.5.5.7.7.25");
    // id-cmc 26
    assert_eq!(oid::ID_CMC_TRUSTED_ANCHORS.to_string(), "1.3.6.1.5.5.7.7.26");
    // id-cmc 27
    assert_eq!(oid::ID_CMC_AUTH_DATA.to_string(), "1.3.6.1.5.5.7.7.27");
    // id-cmc 28
    assert_eq!(oid::ID_CMC_BATCH_REQUESTS.to_string(), "1.3.6.1.5.5.7.7.28");
    // id-cmc 29
    assert_eq!(oid::ID_CMC_BATCH_RESPONSES.to_string(), "1.3.6.1.5.5.7.7.29");
    // id-cmc 30
    assert_eq!(oid::ID_CMC_PUBLISH_CERT.to_string(), "1.3.6.1.5.5.7.7.30");
    // id-cmc 31
    assert_eq!(oid::ID_CMC_MOD_CERT_TEMPLATE.to_string(), "1.3.6.1.5.5.7.7.31");
    // id-cmc 32
    assert_eq!(oid::ID_CMC_CONTROL_PROCESSED.to_string(), "1.3.6.1.5.5.7.7.32");
    // id-cmc 33
    assert_eq!(oid::ID_CMC_POP_LINK_WITNESS_V2.to_string(), "1.3.6.1.5.5.7.7.33");
    // id-cmc 34
    assert_eq!(oid::ID_CMC_IDENTITY_PROOF_V2.to_string(), "1.3.6.1.5.5.7.7.34");
    // id-cmc 35
    assert_eq!(oid::ID_CMC_RA_IDENTITY_WITNESS.to_string(), "1.3.6.1.5.5.7.7.35");
    // id-cmc 36
    assert_eq!(oid::ID_CMC_CHANGE_SUBJECT_NAME.to_string(), "1.3.6.1.5.5.7.7.36");
    // id-cmc 37
    assert_eq!(oid::ID_CMC_RESPONSE_BODY.to_string(), "1.3.6.1.5.5.7.7.37");
    // id-aa 34
    assert_eq!(oid::ID_AA_CMC_UNSIGNED_DATA.to_string(), "1.2.840.113549.1.9.16.2.34");
    // id-pkix id-alg(6) 2
    assert_eq!(oid::ID_ALG_NO_SIGNATURE.to_string(), "1.3.6.1.5.5.7.6.2");
    // id-kp 27
    assert_eq!(oid::ID_KP_CMC_CA.to_string(), "1.3.6.1.5.5.7.3.27");
    // id-kp 28
    assert_eq!(oid::ID_KP_CMC_RA.to_string(), "1.3.6.1.5.5.7.3.28");
    // id-kp 29
    assert_eq!(oid::ID_KP_CMC_ARCHIVE.to_string(), "1.3.6.1.5.5.7.3.29");
    // id-ad 12
    assert_eq!(oid::ID_AD_CMC.to_string(), "1.3.6.1.5.5.7.48.12");
}

#[test]
fn errors_say_what_they_are() {
    use core::error::Error;
    let cases = [
        (CMCError::InvalidForCreation("why"), "cannot be created: why"),
        (CMCError::RepeatedBodyPartID(BodyPartID(201)), "two body parts are numbered 201"),
        (CMCError::ReservedBodyPartID, "a body part is numbered 0"),
        (CMCError::ControlValueCount(BodyPartID(7)), "control 7 does not have one value"),
        (
            CMCError::RepeatedControl(BodyPartID(7)),
            "control 7 repeats one that is to be there once",
        ),
        (CMCError::MisplacedControl(BodyPartID(7)), "control 7 may not be where it is"),
        (CMCError::TooManyBodyParts, "too many body parts whose numbers are out of order"),
    ];
    for (error, text) in cases {
        assert_eq!(error.to_string(), text);
        assert!(error.source().is_none());
    }
    let asn1 = Asn1Error::new(ErrorKind::TrailingData, 3);
    let error = CMCError::from(asn1.clone());
    assert_eq!(error, CMCError::ASN1(asn1.clone()));
    assert_eq!(error.to_string(), format!("ASN.1: {asn1}"));
    assert!(error.source().is_some());
    let error = CMCError::InvalidControlValue(BodyPartID(7), asn1.clone());
    assert_eq!(error.to_string(), format!("the value of control 7: {asn1}"));
    assert!(error.source().is_some());
    let error = CMCError::from(RNGError::ReseedRequired);
    assert_eq!(error, CMCError::RNG(RNGError::ReseedRequired));
    assert_eq!(error.to_string(), format!("RNG: {}", RNGError::ReseedRequired));
    let source = error.source().and_then(|e| e.downcast_ref::<RNGError>());
    assert_eq!(source, Some(&RNGError::ReseedRequired));
    let value = ValueError::IntegerOutOfRange;
    assert_eq!(
        CMCError::from(value.clone()),
        CMCError::ASN1(Asn1Error::new(ErrorKind::InvalidValue(value), 0))
    );
}
