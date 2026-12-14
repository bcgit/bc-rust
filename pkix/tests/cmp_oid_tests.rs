//! The object identifiers of RFC 9810, arc by arc, and the errors' text.

use bouncycastle_core::errors::{RNGError, SignatureError};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{Error as Asn1Error, ErrorKind};
use bouncycastle_pkix::cmp::{CMPError, PKIFailureInfo, oid};

#[test]
fn the_identifiers_are_the_modules() {
    // RFC 9810 Appendix F: id-it is { id-pkix 4 }, "{1 3 6 1 5 5 7 4}".
    let id_it = [
        (oid::ID_IT_CA_PROT_ENC_CERT, 1),
        (oid::ID_IT_SIGN_KEY_PAIR_TYPES, 2),
        (oid::ID_IT_ENC_KEY_PAIR_TYPES, 3),
        (oid::ID_IT_PREFERRED_SYMM_ALG, 4),
        (oid::ID_IT_CA_KEY_UPDATE_INFO, 5),
        (oid::ID_IT_CURRENT_CRL, 6),
        (oid::ID_IT_UNSUPPORTED_OIDS, 7),
        (oid::ID_IT_KEY_PAIR_PARAM_REQ, 10),
        (oid::ID_IT_KEY_PAIR_PARAM_REP, 11),
        (oid::ID_IT_REV_PASSPHRASE, 12),
        (oid::ID_IT_IMPLICIT_CONFIRM, 13),
        (oid::ID_IT_CONFIRM_WAIT_TIME, 14),
        (oid::ID_IT_ORIG_PKI_MESSAGE, 15),
        (oid::ID_IT_SUPP_LANG_TAGS, 16),
        (oid::ID_IT_CA_CERTS, 17),
        (oid::ID_IT_ROOT_CA_KEY_UPDATE, 18),
        (oid::ID_IT_CERT_REQ_TEMPLATE, 19),
        (oid::ID_IT_ROOT_CA_CERT, 20),
        (oid::ID_IT_CERT_PROFILE, 21),
        (oid::ID_IT_CRL_STATUS_LIST, 22),
        (oid::ID_IT_CRLS, 23),
        (oid::ID_IT_KEM_CIPHERTEXT_INFO, 24),
    ];
    for (id, arc) in id_it {
        assert_eq!(id.to_string(), format!("1.3.6.1.5.5.7.4.{arc}"));
    }
    // Sections 5.1.3.2 and 5.1.3.4, and 4.5's id-kp-cmKGA, "kp(3) 32".
    assert_eq!(oid::ID_DH_BASED_MAC.to_string(), "1.2.840.113533.7.66.30");
    assert_eq!(oid::ID_KEM_BASED_MAC.to_string(), "1.2.840.113533.7.66.16");
    assert_eq!(oid::ID_KP_CM_KGA.to_string(), "1.3.6.1.5.5.7.3.32");
}

#[test]
fn errors_say_what_they_are() {
    use core::error::Error;
    let asn1 = Asn1Error::new(ErrorKind::TrailingData, 3);
    let cases = [
        (CMPError::InvalidForCreation("why"), "cannot be created: why"),
        (CMPError::NotProtected, "the message is not protected"),
        (
            CMPError::Validation { fail_info: PKIFailureInfo::badTime, what: "which" },
            "not valid: which",
        ),
        (CMPError::Rejected, "the request was rejected"),
        (CMPError::Waiting, "the response is delayed"),
    ];
    for (error, text) in cases {
        assert_eq!(error.to_string(), text);
        assert!(error.source().is_none());
    }
    let error = CMPError::ASN1(asn1.clone());
    assert_eq!(error.to_string(), format!("ASN.1: {asn1}"));
    assert!(error.source().is_some());
    let error = CMPError::PKIX(PKIXError::AlgorithmMismatch);
    assert_eq!(error.to_string(), PKIXError::AlgorithmMismatch.to_string());
    assert!(error.source().is_some());
    // A signature that fails is the module's, from an operator as from a key.
    let failed = || SignatureError::SignatureVerificationFailed;
    let error = CMPError::from(PKIXError::Signature(failed()));
    assert_eq!(error, CMPError::Signature(failed()));
    assert_eq!(error.to_string(), format!("signature: {}", failed()));
    assert!(error.source().is_some());
    let error = CMPError::RNG(RNGError::GenericError("x"));
    assert!(error.to_string().starts_with("RNG: "));
    assert!(error.source().is_some());

    // An operator's ASN.1 error is the module's.
    assert_eq!(CMPError::from(PKIXError::ASN1(asn1.clone())), CMPError::ASN1(asn1));
    assert_eq!(
        CMPError::from(PKIXError::AlgorithmMismatch),
        CMPError::PKIX(PKIXError::AlgorithmMismatch)
    );
}
