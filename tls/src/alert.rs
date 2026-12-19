//! The alert protocol (RFC 9846 Section 6).

use crate::TLSError;

/// `AlertDescription` (RFC 9846 Appendix B.2): the values TLS 1.3 uses, and
/// [`Unknown`](Self::Unknown) for any other, a reserved one included, which a peer may
/// still send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AlertDescription {
    /// `close_notify(0)`.
    CloseNotify,
    /// `unexpected_message(10)`.
    UnexpectedMessage,
    /// `bad_record_mac(20)`.
    BadRecordMAC,
    /// `record_overflow(22)`.
    RecordOverflow,
    /// `handshake_failure(40)`.
    HandshakeFailure,
    /// `bad_certificate(42)`.
    BadCertificate,
    /// `unsupported_certificate(43)`.
    UnsupportedCertificate,
    /// `certificate_revoked(44)`.
    CertificateRevoked,
    /// `certificate_expired(45)`.
    CertificateExpired,
    /// `certificate_unknown(46)`.
    CertificateUnknown,
    /// `illegal_parameter(47)`.
    IllegalParameter,
    /// `unknown_ca(48)`.
    UnknownCA,
    /// `access_denied(49)`.
    AccessDenied,
    /// `decode_error(50)`.
    DecodeError,
    /// `decrypt_error(51)`.
    DecryptError,
    /// `protocol_version(70)`.
    ProtocolVersion,
    /// `insufficient_security(71)`.
    InsufficientSecurity,
    /// `internal_error(80)`.
    InternalError,
    /// `inappropriate_fallback(86)`.
    InappropriateFallback,
    /// `user_canceled(90)`.
    UserCanceled,
    /// `missing_extension(109)`.
    MissingExtension,
    /// `unsupported_extension(110)`.
    UnsupportedExtension,
    /// `unrecognized_name(112)`.
    UnrecognizedName,
    /// `bad_certificate_status_response(113)`.
    BadCertificateStatusResponse,
    /// `unknown_psk_identity(115)`.
    UnknownPSKIdentity,
    /// `certificate_required(116)`.
    CertificateRequired,
    /// `general_error(117)`: "an error condition in cases when either no more specific
    /// error is available or the senders wishes to conceal the specific error code". Read;
    /// never sent, each error here having its own alert.
    GeneralError,
    /// `no_application_protocol(120)`.
    NoApplicationProtocol,
    /// A value that is none of the above: "Unknown Alert types MUST be treated as error
    /// alerts".
    Unknown(u8),
}

impl AlertDescription {
    /// The value on the wire.
    pub const fn to_u8(self) -> u8 {
        match self {
            AlertDescription::CloseNotify => 0,
            AlertDescription::UnexpectedMessage => 10,
            AlertDescription::BadRecordMAC => 20,
            AlertDescription::RecordOverflow => 22,
            AlertDescription::HandshakeFailure => 40,
            AlertDescription::BadCertificate => 42,
            AlertDescription::UnsupportedCertificate => 43,
            AlertDescription::CertificateRevoked => 44,
            AlertDescription::CertificateExpired => 45,
            AlertDescription::CertificateUnknown => 46,
            AlertDescription::IllegalParameter => 47,
            AlertDescription::UnknownCA => 48,
            AlertDescription::AccessDenied => 49,
            AlertDescription::DecodeError => 50,
            AlertDescription::DecryptError => 51,
            AlertDescription::ProtocolVersion => 70,
            AlertDescription::InsufficientSecurity => 71,
            AlertDescription::InternalError => 80,
            AlertDescription::InappropriateFallback => 86,
            AlertDescription::UserCanceled => 90,
            AlertDescription::MissingExtension => 109,
            AlertDescription::UnsupportedExtension => 110,
            AlertDescription::UnrecognizedName => 112,
            AlertDescription::BadCertificateStatusResponse => 113,
            AlertDescription::UnknownPSKIdentity => 115,
            AlertDescription::CertificateRequired => 116,
            AlertDescription::GeneralError => 117,
            AlertDescription::NoApplicationProtocol => 120,
            AlertDescription::Unknown(value) => value,
        }
    }

    /// The description with the value `value`.
    pub const fn from_u8(value: u8) -> Self {
        match value {
            0 => AlertDescription::CloseNotify,
            10 => AlertDescription::UnexpectedMessage,
            20 => AlertDescription::BadRecordMAC,
            22 => AlertDescription::RecordOverflow,
            40 => AlertDescription::HandshakeFailure,
            42 => AlertDescription::BadCertificate,
            43 => AlertDescription::UnsupportedCertificate,
            44 => AlertDescription::CertificateRevoked,
            45 => AlertDescription::CertificateExpired,
            46 => AlertDescription::CertificateUnknown,
            47 => AlertDescription::IllegalParameter,
            48 => AlertDescription::UnknownCA,
            49 => AlertDescription::AccessDenied,
            50 => AlertDescription::DecodeError,
            51 => AlertDescription::DecryptError,
            70 => AlertDescription::ProtocolVersion,
            71 => AlertDescription::InsufficientSecurity,
            80 => AlertDescription::InternalError,
            86 => AlertDescription::InappropriateFallback,
            90 => AlertDescription::UserCanceled,
            109 => AlertDescription::MissingExtension,
            110 => AlertDescription::UnsupportedExtension,
            112 => AlertDescription::UnrecognizedName,
            113 => AlertDescription::BadCertificateStatusResponse,
            115 => AlertDescription::UnknownPSKIdentity,
            116 => AlertDescription::CertificateRequired,
            117 => AlertDescription::GeneralError,
            120 => AlertDescription::NoApplicationProtocol,
            other => AlertDescription::Unknown(other),
        }
    }

    /// Whether this is one of the two closure alerts of Section 6.1, `close_notify` and
    /// `user_canceled`. Every other alert, an unknown one included, is an error alert,
    /// which ends the connection.
    pub const fn is_closure(self) -> bool {
        matches!(self, AlertDescription::CloseNotify | AlertDescription::UserCanceled)
    }
}

/// `Alert` (RFC 9846 Appendix B.2), as a description alone: "In TLS 1.3, the severity is
/// implicit in the type of alert being sent, and the "level" field can safely be ignored"
/// (Section 6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Alert {
    /// What the alert says.
    pub description: AlertDescription,
}

impl Alert {
    /// The length of an alert's encoding.
    pub const LEN: usize = 2;

    /// `AlertLevel` `warning`.
    const WARNING: u8 = 1;
    /// `AlertLevel` `fatal`.
    const FATAL: u8 = 2;

    /// The alert with `description`.
    pub const fn new(description: AlertDescription) -> Self {
        Alert { description }
    }

    /// The alert as sent: the level is `warning` for a closure alert and `fatal` for every
    /// other, "All the alerts listed in Section 6.2 MUST be sent with AlertLevel=fatal".
    pub const fn encode(&self) -> [u8; Self::LEN] {
        let level = if self.description.is_closure() { Self::WARNING } else { Self::FATAL };
        [level, self.description.to_u8()]
    }

    /// The alert in `fragment`, the content of one record of the alert type. The level is
    /// not looked at: an error alert is one "regardless of the AlertLevel in the message".
    ///
    /// # Errors
    /// [`TLSError::Decode`] if `fragment` is not two octets.
    pub const fn decode(fragment: &[u8]) -> Result<Self, TLSError> {
        match fragment {
            [_level, description] => Ok(Alert::new(AlertDescription::from_u8(*description))),
            _ => Err(TLSError::Decode("an alert is two octets")),
        }
    }
}
