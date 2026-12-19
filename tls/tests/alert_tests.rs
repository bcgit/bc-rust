//! Alerts (RFC 9846 Section 6, Appendix B.2).

use bouncycastle_tls::TLSError;
use bouncycastle_tls::alert::{Alert, AlertDescription};

/// Appendix B.2's `AlertDescription`, without the values marked RESERVED.
const DESCRIPTIONS: [(AlertDescription, u8); 28] = [
    (AlertDescription::CloseNotify, 0),
    (AlertDescription::UnexpectedMessage, 10),
    (AlertDescription::BadRecordMAC, 20),
    (AlertDescription::RecordOverflow, 22),
    (AlertDescription::HandshakeFailure, 40),
    (AlertDescription::BadCertificate, 42),
    (AlertDescription::UnsupportedCertificate, 43),
    (AlertDescription::CertificateRevoked, 44),
    (AlertDescription::CertificateExpired, 45),
    (AlertDescription::CertificateUnknown, 46),
    (AlertDescription::IllegalParameter, 47),
    (AlertDescription::UnknownCA, 48),
    (AlertDescription::AccessDenied, 49),
    (AlertDescription::DecodeError, 50),
    (AlertDescription::DecryptError, 51),
    (AlertDescription::ProtocolVersion, 70),
    (AlertDescription::InsufficientSecurity, 71),
    (AlertDescription::InternalError, 80),
    (AlertDescription::InappropriateFallback, 86),
    (AlertDescription::UserCanceled, 90),
    (AlertDescription::MissingExtension, 109),
    (AlertDescription::UnsupportedExtension, 110),
    (AlertDescription::UnrecognizedName, 112),
    (AlertDescription::BadCertificateStatusResponse, 113),
    (AlertDescription::UnknownPSKIdentity, 115),
    (AlertDescription::CertificateRequired, 116),
    (AlertDescription::GeneralError, 117),
    (AlertDescription::NoApplicationProtocol, 120),
];

#[test]
fn every_value_has_one_description() {
    for value in 0..=255u8 {
        let description = AlertDescription::from_u8(value);
        assert_eq!(description.to_u8(), value);
        match DESCRIPTIONS.iter().find(|(_, v)| *v == value) {
            Some((named, _)) => assert_eq!(description, *named),
            // A reserved value (21, decryption_failed_RESERVED, say) is not one of ours.
            None => assert_eq!(description, AlertDescription::Unknown(value)),
        }
    }
    assert_eq!(AlertDescription::from_u8(21), AlertDescription::Unknown(21));
}

#[test]
fn only_the_closure_alerts_are_warnings() {
    for (description, value) in DESCRIPTIONS {
        let closure = matches!(value, 0 | 90);
        assert_eq!(description.is_closure(), closure, "{description:?}");
        let alert = Alert::new(description);
        assert_eq!(alert.encode(), [if closure { 1 } else { 2 }, value]);
    }
    let unknown = Alert::new(AlertDescription::Unknown(200));
    assert!(!unknown.description.is_closure());
    assert_eq!(unknown.encode(), [2, 200]);
}

#[test]
fn an_alert_is_read_whatever_its_level() {
    assert_eq!(Alert::LEN, 2);
    for level in [0, 1, 2, 255] {
        assert_eq!(Alert::decode(&[level, 40]), Ok(Alert::new(AlertDescription::HandshakeFailure)));
        assert_eq!(Alert::decode(&[level, 0]), Ok(Alert::new(AlertDescription::CloseNotify)));
    }
    for fragment in [&[][..], &[2], &[2, 40, 0]] {
        assert_eq!(Alert::decode(fragment), Err(TLSError::Decode("an alert is two octets")));
    }
}

#[test]
fn an_error_names_the_alert_it_ends_the_connection_with() {
    use std::string::ToString;
    let cases = [
        (TLSError::Decode("x"), Some(AlertDescription::DecodeError), "decode error: x"),
        (
            TLSError::IllegalParameter("y"),
            Some(AlertDescription::IllegalParameter),
            "illegal parameter: y",
        ),
        (
            TLSError::AlertReceived(AlertDescription::BadRecordMAC),
            None,
            "the peer sent the alert BadRecordMAC",
        ),
        (
            TLSError::BufferTooShort { buffer: "incoming", required: 9 },
            None,
            "the incoming buffer is too short: 9 octets are needed",
        ),
        (
            TLSError::OutputTooShort { required: 7 },
            None,
            "the output buffer is too short: 7 octets are needed",
        ),
        (TLSError::InvalidForSending("z"), None, "not valid for sending: z"),
        (TLSError::KeyExchange("k"), Some(AlertDescription::InternalError), "key exchange: k"),
        (
            TLSError::TicketProtection("t"),
            Some(AlertDescription::InternalError),
            "ticket protection: t",
        ),
        (
            TLSError::SignatureMismatch,
            Some(AlertDescription::DecryptError),
            "the peer's CertificateVerify does not verify",
        ),
        (
            TLSError::BadCertificate("b"),
            Some(AlertDescription::BadCertificate),
            "bad certificate: b",
        ),
        (
            TLSError::UnsupportedCertificate("u"),
            Some(AlertDescription::UnsupportedCertificate),
            "unsupported certificate: u",
        ),
        (
            TLSError::CertificateRevoked,
            Some(AlertDescription::CertificateRevoked),
            "a certificate of the peer's is revoked",
        ),
        (
            TLSError::CertificateExpired,
            Some(AlertDescription::CertificateExpired),
            "a certificate of the peer's is expired or not yet valid",
        ),
        (
            TLSError::CertificateUnknown("c"),
            Some(AlertDescription::CertificateUnknown),
            "certificate not accepted: c",
        ),
        (
            TLSError::UnknownCA,
            Some(AlertDescription::UnknownCA),
            "no trust anchor issued the peer's certificates",
        ),
        (TLSError::Closed, None, "the connection is closed"),
        (TLSError::Truncated, None, "the transport ended before the peer's close_notify"),
    ];
    for (error, alert, text) in cases {
        assert_eq!(error.alert(), alert);
        assert_eq!(error.to_string(), text);
    }
}
