//! The object identifiers of RFC 4211 and RFC 9810's registration controls, arc by arc, and
//! the errors' text.

use bouncycastle_core::errors::SignatureError;
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{Error as Asn1Error, ErrorKind};
use bouncycastle_pkix::crmf::{CRMFError, oid};

#[test]
fn the_identifiers_are_the_modules() {
    // RFC 4211 Appendix B: id-pkip is { id-pkix 5 }, id-regCtrl { id-pkip 1 }, id-regInfo
    // { id-pkip 2 }.
    assert_eq!(oid::ID_REG_CTRL_REG_TOKEN.to_string(), "1.3.6.1.5.5.7.5.1.1");
    assert_eq!(oid::ID_REG_CTRL_AUTHENTICATOR.to_string(), "1.3.6.1.5.5.7.5.1.2");
    assert_eq!(oid::ID_REG_CTRL_PKI_PUBLICATION_INFO.to_string(), "1.3.6.1.5.5.7.5.1.3");
    assert_eq!(oid::ID_REG_CTRL_PKI_ARCHIVE_OPTIONS.to_string(), "1.3.6.1.5.5.7.5.1.4");
    assert_eq!(oid::ID_REG_CTRL_OLD_CERT_ID.to_string(), "1.3.6.1.5.5.7.5.1.5");
    assert_eq!(oid::ID_REG_CTRL_PROTOCOL_ENCR_KEY.to_string(), "1.3.6.1.5.5.7.5.1.6");
    assert_eq!(oid::ID_REG_INFO_UTF8_PAIRS.to_string(), "1.3.6.1.5.5.7.5.2.1");
    assert_eq!(oid::ID_REG_INFO_CERT_REQ.to_string(), "1.3.6.1.5.5.7.5.2.2");
    assert_eq!(oid::ID_CT_ENC_KEY_WITH_ID.to_string(), "1.2.840.113549.1.9.16.1.21");
    // RFC 9810 Appendix F.
    assert_eq!(oid::ID_REG_CTRL_ALT_CERT_TEMPLATE.to_string(), "1.3.6.1.5.5.7.5.1.7");
    assert_eq!(oid::ID_REG_CTRL_ALG_ID.to_string(), "1.3.6.1.5.5.7.5.1.11");
    assert_eq!(oid::ID_REG_CTRL_RSA_KEY_LEN.to_string(), "1.3.6.1.5.5.7.5.1.12");
}

#[test]
fn errors_say_what_they_are() {
    use core::error::Error;
    let asn1 = Asn1Error::new(ErrorKind::TrailingData, 3);
    let cases = [
        (CRMFError::InvalidForCreation("why"), "cannot be created: why"),
        (CRMFError::NoProofOfPossession, "no proof of possession"),
        (CRMFError::ProofOfPossessionKind, "the proof of possession is of another kind"),
        (CRMFError::PoposkInput, "poposkInput is present with a full template, or absent without"),
        (CRMFError::PublicKeyMismatch, "the public key in poposkInput is not the template's"),
        (CRMFError::PublicKeyMAC, "a publicKeyMAC is not verified here"),
        (CRMFError::NoPublicKeyMAC, "the request has no publicKeyMAC"),
        (CRMFError::RepeatedControl, "a control is repeated"),
    ];
    for (error, text) in cases {
        assert_eq!(error.to_string(), text);
        assert!(error.source().is_none());
    }
    let error = CRMFError::ASN1(asn1.clone());
    assert_eq!(error.to_string(), format!("ASN.1: {asn1}"));
    assert!(error.source().is_some());
    let error = CRMFError::PKIX(PKIXError::AlgorithmMismatch);
    assert_eq!(error.to_string(), PKIXError::AlgorithmMismatch.to_string());
    assert!(error.source().is_some());
    // A signature that fails is the module's, from an operator as from a key.
    let failed = || SignatureError::SignatureVerificationFailed;
    let error = CRMFError::from(PKIXError::Signature(failed()));
    assert_eq!(error, CRMFError::Signature(failed()));
    assert_eq!(error.to_string(), format!("signature: {}", failed()));
    assert!(error.source().is_some());

    // An operator's ASN.1 error is the module's.
    assert_eq!(CRMFError::from(PKIXError::ASN1(asn1.clone())), CRMFError::ASN1(asn1));
    assert_eq!(
        CRMFError::from(PKIXError::AlgorithmMismatch),
        CRMFError::PKIX(PKIXError::AlgorithmMismatch)
    );
}
