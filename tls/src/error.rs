//! The crate's error.

use crate::alert::AlertDescription;

/// What a TLS operation can fail with. An error that comes of what the peer sent names the
/// alert the connection is to be ended with ([`alert`](Self::alert)).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TLSError {
    /// What the peer sent "cannot be parsed according to the syntax (e.g., have a length
    /// extending beyond the message boundary or contain an out-of-range length)": ended
    /// with `decode_error` (RFC 9846 Section 6).
    Decode(&'static str),
    /// What the peer sent is "syntactically correct but semantically invalid": ended with
    /// `illegal_parameter`.
    IllegalParameter(&'static str),
    /// The peer sent an extension that answers none it was sent: ended with
    /// `unsupported_extension` (RFC 9846 Section 4.3). It is for the state machines, which
    /// know what was sent; no decoder returns it. An extension this crate knows, in a
    /// message it is not for, is [`IllegalParameter`](Self::IllegalParameter).
    UnsupportedExtension(&'static str),
    /// A message lacks "an extension that is mandatory to send for the offered TLS version
    /// or other negotiated parameters": ended with `missing_extension` (Section 6.2).
    MissingExtension(&'static str),
    /// The peer offers or selects a version of the protocol that is "recognized but not
    /// supported": ended with `protocol_version` (Section 6.2).
    ProtocolVersion(&'static str),
    /// No "acceptable set of security parameters" could be negotiated "given the options
    /// available": ended with `handshake_failure` (Section 6.2).
    HandshakeFailure(&'static str),
    /// The client offers application protocols and "the server supports no protocols that
    /// the client advertises": ended with `no_application_protocol` (RFC 7301 Section 3.2).
    NoApplicationProtocol,
    /// The key of this side's certificate did not sign the handshake: the key, or the
    /// device it is in, refused or failed. Ended with `internal_error`.
    Signing(&'static str),
    /// What the peer sent is within the protocol and over a limit of this implementation
    /// or of its caller: a handshake message longer than the caller takes, more extensions
    /// than a block is checked for repeats over. Ended with `internal_error`, "An internal
    /// error unrelated to the peer or the correctness of the protocol (such as a memory
    /// allocation failure) makes it impossible to continue" (Section 6.2): the peer broke
    /// no rule, and no alert of the RFC is for a message that is only too large.
    LimitExceeded(&'static str),
    /// A client that was required to authenticate sent no certificates: ended with
    /// `certificate_required` (Section 4.5.1.3).
    CertificateRequired,
    /// The peer sent an error alert, which ended the connection.
    AlertReceived(AlertDescription),
    /// One of the [`ConnectionBuffers`](crate::connection::ConnectionBuffers) a connection
    /// was to be made with is shorter than its configuration's least
    /// ([`BufferLens`](crate::connection::BufferLens)).
    BufferTooShort {
        /// Which: `"incoming"`, `"outgoing"` or `"handshake"`.
        buffer: &'static str,
        /// Its least length.
        required: usize,
    },
    /// A buffer of the caller's is too short for what was to be written to it; `required`
    /// is a length that serves.
    OutputTooShort {
        /// A length that is enough.
        required: usize,
    },
    /// A value given for sending does not fit the field it goes in.
    InvalidForSending(&'static str),
    /// What the caller handed over to be read is not what the function takes: a buffer
    /// that is not one whole record. It is the caller's framing that is wrong, not what
    /// the peer sent, so no alert goes with it.
    InvalidInput(&'static str),
    /// The peer's Finished is not the one the handshake gives: ended with `decrypt_error`
    /// (RFC 9846 Section 4.5.3).
    FinishedMismatch,
    /// The binder of the pre-shared key a client offered is not the one the key gives:
    /// ended with `decrypt_error`, which is for where "A handshake (not record layer)
    /// cryptographic operation failed, including being unable to correctly verify a
    /// signature or validate a Finished message or a PSK binder" (Section 6.2).
    BinderMismatch,
    /// The peer's CertificateVerify is not a signature over the handshake by the key of its
    /// certificate: ended with `decrypt_error` (Section 4.5.2).
    SignatureMismatch,
    /// A certificate of the peer's "was corrupt, contained signatures that did not verify
    /// correctly, etc.": ended with `bad_certificate` (Section 6.2).
    BadCertificate(&'static str),
    /// A certificate of the peer's "was of an unsupported type", or its key may not make
    /// the signature the handshake needs: ended with `unsupported_certificate`.
    UnsupportedCertificate(&'static str),
    /// A certificate of the peer's "was revoked by its signer": ended with
    /// `certificate_revoked`.
    CertificateRevoked,
    /// A certificate of the peer's "has expired or is not currently valid": ended with
    /// `certificate_expired`.
    CertificateExpired,
    /// "Some other (unspecified) issue arose in processing the certificate, rendering it
    /// unacceptable": ended with `certificate_unknown`.
    CertificateUnknown(&'static str),
    /// "A valid certificate chain or partial chain was received, but the certificate was
    /// not accepted because the CA certificate could not be located or could not be matched
    /// with a known trust anchor": ended with `unknown_ca`.
    UnknownCA,
    /// The connection was closed for sending, or by the peer for receiving, before the
    /// call: nothing was done.
    Closed,
    /// The transport ended before the peer's `close_notify`: what was received may have
    /// been cut short (RFC 9846 Section 6.1, "to avoid a truncation attack"). Nothing is
    /// sent.
    Truncated,
    /// A step of the key schedule could not be computed: a length HKDF does not give, or
    /// a secret HKDF refuses as a key. Ended with `internal_error`.
    KeySchedule(&'static str),
    /// This side's half of the key exchange could not be computed: the RNG failed or is
    /// weaker than the group requires, an ECDH secret came out all zero, or, in the hybrid,
    /// "ML-KEM decapsulation fails for any other reason" than the peer's share
    /// (RFC 10024 Section 4.2). Ended with `internal_error`. A share of the peer's that a group refuses is
    /// [`IllegalParameter`](Self::IllegalParameter).
    KeyExchange(&'static str),
    /// A record, or a message in one, that may not arrive where it did or as it is: ended
    /// with `unexpected_message` (RFC 9846 Sections 5 and 5.4).
    UnexpectedMessage(&'static str),
    /// A record longer than the protocol allows: ended with `record_overflow` (Sections
    /// 5.1 and 5.2).
    RecordOverflow,
    /// A protected record did not open: ended with `bad_record_mac` (Section 5.2).
    BadRecordMAC,
    /// The traffic key has protected as many records as it has sequence numbers for
    /// (Section 5.3). The connection is closed; nothing more is sent under the key.
    SequenceExhausted,
    /// As many KeyUpdates have been sent as a connection may send, "sending
    /// implementations MUST NOT allow the epoch -- and hence the number of key updates --
    /// to exceed 2^48-1" (Section 4.7.3): no other is sent, and where the key written
    /// under is at its limit of records as well the connection is closed, a
    /// `close_notify` the last record under the key (Section 5.5) if the outgoing buffer
    /// has the room for it then: it is not kept back for later.
    KeyUpdatesExhausted,
    /// The AEAD refused a record being protected. Ended with `internal_error`.
    RecordProtection(&'static str),
    /// A ticket could not be sealed, or one that was this server's could not be opened,
    /// for a failure of this end's: its RNG, or a key that is not what the
    /// [`TicketProtector`](crate::resumption::TicketProtector) takes. Ended with
    /// `internal_error`.
    TicketProtection(&'static str),
}

impl TLSError {
    /// The alert to send before closing the connection on this error, if it is one the
    /// peer is told of.
    pub const fn alert(&self) -> Option<AlertDescription> {
        match self {
            TLSError::Decode(_) => Some(AlertDescription::DecodeError),
            TLSError::IllegalParameter(_) => Some(AlertDescription::IllegalParameter),
            TLSError::UnsupportedExtension(_) => Some(AlertDescription::UnsupportedExtension),
            TLSError::MissingExtension(_) => Some(AlertDescription::MissingExtension),
            TLSError::FinishedMismatch | TLSError::BinderMismatch | TLSError::SignatureMismatch => {
                Some(AlertDescription::DecryptError)
            }
            TLSError::BadCertificate(_) => Some(AlertDescription::BadCertificate),
            TLSError::UnsupportedCertificate(_) => Some(AlertDescription::UnsupportedCertificate),
            TLSError::CertificateRevoked => Some(AlertDescription::CertificateRevoked),
            TLSError::CertificateExpired => Some(AlertDescription::CertificateExpired),
            TLSError::CertificateUnknown(_) => Some(AlertDescription::CertificateUnknown),
            TLSError::UnknownCA => Some(AlertDescription::UnknownCA),
            TLSError::CertificateRequired => Some(AlertDescription::CertificateRequired),
            TLSError::ProtocolVersion(_) => Some(AlertDescription::ProtocolVersion),
            TLSError::HandshakeFailure(_) => Some(AlertDescription::HandshakeFailure),
            TLSError::NoApplicationProtocol => Some(AlertDescription::NoApplicationProtocol),
            TLSError::KeySchedule(_)
            | TLSError::Signing(_)
            | TLSError::KeyExchange(_)
            | TLSError::RecordProtection(_)
            | TLSError::TicketProtection(_)
            | TLSError::LimitExceeded(_) => Some(AlertDescription::InternalError),
            TLSError::UnexpectedMessage(_) => Some(AlertDescription::UnexpectedMessage),
            TLSError::RecordOverflow => Some(AlertDescription::RecordOverflow),
            TLSError::BadRecordMAC => Some(AlertDescription::BadRecordMAC),
            TLSError::AlertReceived(_)
            | TLSError::BufferTooShort { .. }
            | TLSError::OutputTooShort { .. }
            | TLSError::SequenceExhausted
            | TLSError::KeyUpdatesExhausted
            | TLSError::InvalidForSending(_)
            | TLSError::InvalidInput(_)
            | TLSError::Closed
            | TLSError::Truncated => None,
        }
    }
}

impl core::fmt::Display for TLSError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            TLSError::Decode(what) => write!(f, "decode error: {what}"),
            TLSError::IllegalParameter(what) => write!(f, "illegal parameter: {what}"),
            TLSError::UnsupportedExtension(what) => write!(f, "unsupported extension: {what}"),
            TLSError::MissingExtension(what) => write!(f, "missing extension: {what}"),
            TLSError::ProtocolVersion(what) => write!(f, "protocol version: {what}"),
            TLSError::HandshakeFailure(what) => write!(f, "handshake failure: {what}"),
            TLSError::NoApplicationProtocol => {
                write!(f, "no application protocol the client offers is served")
            }
            TLSError::Signing(what) => write!(f, "signing the handshake: {what}"),
            TLSError::LimitExceeded(what) => write!(f, "over a local limit: {what}"),
            TLSError::AlertReceived(alert) => write!(f, "the peer sent the alert {alert:?}"),
            TLSError::BufferTooShort { buffer, required } => {
                write!(f, "the {buffer} buffer is too short: {required} octets are needed")
            }
            TLSError::OutputTooShort { required } => {
                write!(f, "the output buffer is too short: {required} octets are needed")
            }
            TLSError::InvalidForSending(what) => write!(f, "not valid for sending: {what}"),
            TLSError::InvalidInput(what) => write!(f, "not valid input: {what}"),
            TLSError::FinishedMismatch => write!(f, "the peer's Finished does not verify"),
            TLSError::BinderMismatch => write!(f, "the pre-shared key's binder does not verify"),
            TLSError::SignatureMismatch => {
                write!(f, "the peer's CertificateVerify does not verify")
            }
            TLSError::BadCertificate(what) => write!(f, "bad certificate: {what}"),
            TLSError::UnsupportedCertificate(what) => write!(f, "unsupported certificate: {what}"),
            TLSError::CertificateRevoked => write!(f, "a certificate of the peer's is revoked"),
            TLSError::CertificateExpired => {
                write!(f, "a certificate of the peer's is expired or not yet valid")
            }
            TLSError::CertificateUnknown(what) => write!(f, "certificate not accepted: {what}"),
            TLSError::UnknownCA => write!(f, "no trust anchor issued the peer's certificates"),
            TLSError::CertificateRequired => {
                write!(f, "the client sent no certificates where one is required")
            }
            TLSError::Closed => write!(f, "the connection is closed"),
            TLSError::Truncated => {
                write!(f, "the transport ended before the peer's close_notify")
            }
            TLSError::KeySchedule(what) => write!(f, "key schedule: {what}"),
            TLSError::KeyExchange(what) => write!(f, "key exchange: {what}"),
            TLSError::UnexpectedMessage(what) => write!(f, "unexpected message: {what}"),
            TLSError::RecordOverflow => write!(f, "a record is longer than the protocol allows"),
            TLSError::BadRecordMAC => write!(f, "a protected record did not open"),
            TLSError::SequenceExhausted => {
                write!(f, "the traffic key has no sequence number left")
            }
            TLSError::KeyUpdatesExhausted => {
                write!(f, "as many key updates have been sent as a connection may send")
            }
            TLSError::RecordProtection(what) => write!(f, "record protection: {what}"),
            TLSError::TicketProtection(what) => write!(f, "ticket protection: {what}"),
        }
    }
}

impl core::error::Error for TLSError {}

/// A connection's record of the error that ended it, or of none: an `Option<TLSError>` has
/// padding and, for most variants, payload bytes that are not written, which a connection
/// would keep as its caller's stack had them. Every byte of this is written.
#[derive(Clone, Copy)]
pub(crate) struct Failure {
    /// Which variant, counted from 1, and 0 for none.
    kind: usize,
    text: &'static str,
    number: usize,
}

const _: () = assert!(size_of::<Failure>() == 4 * size_of::<usize>(), "Failure has padding");

impl Failure {
    /// No error.
    pub(crate) const NONE: Self = Self { kind: 0, text: "", number: 0 };

    /// The record of `error`.
    pub(crate) const fn of(error: TLSError) -> Self {
        let (kind, text, number) = match error {
            TLSError::Decode(text) => (1, text, 0),
            TLSError::IllegalParameter(text) => (2, text, 0),
            TLSError::UnsupportedExtension(text) => (3, text, 0),
            TLSError::MissingExtension(text) => (4, text, 0),
            TLSError::ProtocolVersion(text) => (5, text, 0),
            TLSError::HandshakeFailure(text) => (6, text, 0),
            TLSError::NoApplicationProtocol => (7, "", 0),
            TLSError::Signing(text) => (8, text, 0),
            TLSError::LimitExceeded(text) => (9, text, 0),
            TLSError::CertificateRequired => (10, "", 0),
            TLSError::AlertReceived(alert) => (11, "", alert.to_u8() as usize),
            TLSError::BufferTooShort { buffer, required } => (12, buffer, required),
            TLSError::OutputTooShort { required } => (13, "", required),
            TLSError::InvalidForSending(text) => (14, text, 0),
            TLSError::InvalidInput(text) => (15, text, 0),
            TLSError::FinishedMismatch => (16, "", 0),
            TLSError::BinderMismatch => (17, "", 0),
            TLSError::SignatureMismatch => (18, "", 0),
            TLSError::BadCertificate(text) => (19, text, 0),
            TLSError::UnsupportedCertificate(text) => (20, text, 0),
            TLSError::CertificateRevoked => (21, "", 0),
            TLSError::CertificateExpired => (22, "", 0),
            TLSError::CertificateUnknown(text) => (23, text, 0),
            TLSError::UnknownCA => (24, "", 0),
            TLSError::Closed => (25, "", 0),
            TLSError::Truncated => (26, "", 0),
            TLSError::KeySchedule(text) => (27, text, 0),
            TLSError::KeyExchange(text) => (28, text, 0),
            TLSError::UnexpectedMessage(text) => (29, text, 0),
            TLSError::RecordOverflow => (30, "", 0),
            TLSError::BadRecordMAC => (31, "", 0),
            TLSError::SequenceExhausted => (32, "", 0),
            TLSError::KeyUpdatesExhausted => (33, "", 0),
            TLSError::RecordProtection(text) => (34, text, 0),
            TLSError::TicketProtection(text) => (35, text, 0),
        };
        Self { kind, text, number }
    }

    /// The error, if there is one. A record that is of no variant is an error too: a
    /// connection that cannot say why it failed has not thereby not failed.
    pub(crate) const fn get(&self) -> Option<TLSError> {
        Some(match self.kind {
            0 => return None,
            1 => TLSError::Decode(self.text),
            2 => TLSError::IllegalParameter(self.text),
            3 => TLSError::UnsupportedExtension(self.text),
            4 => TLSError::MissingExtension(self.text),
            5 => TLSError::ProtocolVersion(self.text),
            6 => TLSError::HandshakeFailure(self.text),
            7 => TLSError::NoApplicationProtocol,
            8 => TLSError::Signing(self.text),
            9 => TLSError::LimitExceeded(self.text),
            10 => TLSError::CertificateRequired,
            11 => TLSError::AlertReceived(AlertDescription::from_u8(self.number as u8)),
            12 => TLSError::BufferTooShort { buffer: self.text, required: self.number },
            13 => TLSError::OutputTooShort { required: self.number },
            14 => TLSError::InvalidForSending(self.text),
            15 => TLSError::InvalidInput(self.text),
            16 => TLSError::FinishedMismatch,
            17 => TLSError::BinderMismatch,
            18 => TLSError::SignatureMismatch,
            19 => TLSError::BadCertificate(self.text),
            20 => TLSError::UnsupportedCertificate(self.text),
            21 => TLSError::CertificateRevoked,
            22 => TLSError::CertificateExpired,
            23 => TLSError::CertificateUnknown(self.text),
            24 => TLSError::UnknownCA,
            25 => TLSError::Closed,
            26 => TLSError::Truncated,
            27 => TLSError::KeySchedule(self.text),
            28 => TLSError::KeyExchange(self.text),
            29 => TLSError::UnexpectedMessage(self.text),
            30 => TLSError::RecordOverflow,
            31 => TLSError::BadRecordMAC,
            32 => TLSError::SequenceExhausted,
            33 => TLSError::KeyUpdatesExhausted,
            34 => TLSError::RecordProtection(self.text),
            35 => TLSError::TicketProtection(self.text),
            _ => TLSError::InvalidInput("the connection failed with an error it has no record of"),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An error of the first variant.
    const FIRST: TLSError = TLSError::Decode("a");

    /// An error of the variant after `error`'s, and `None` after the last. The match is
    /// exhaustive, so a variant added to [`TLSError`] has an arm here, and is reached by the
    /// tests when the arm before it gives it.
    fn after(error: TLSError) -> Option<TLSError> {
        match error {
            TLSError::Decode(_) => Some(TLSError::IllegalParameter("b")),
            TLSError::IllegalParameter(_) => Some(TLSError::UnsupportedExtension("c")),
            TLSError::UnsupportedExtension(_) => Some(TLSError::MissingExtension("d")),
            TLSError::MissingExtension(_) => Some(TLSError::ProtocolVersion("e")),
            TLSError::ProtocolVersion(_) => Some(TLSError::HandshakeFailure("f")),
            TLSError::HandshakeFailure(_) => Some(TLSError::NoApplicationProtocol),
            TLSError::NoApplicationProtocol => Some(TLSError::Signing("g")),
            TLSError::Signing(_) => Some(TLSError::LimitExceeded("h")),
            TLSError::LimitExceeded(_) => Some(TLSError::CertificateRequired),
            TLSError::CertificateRequired => {
                Some(TLSError::AlertReceived(AlertDescription::from_u8(48)))
            }
            TLSError::AlertReceived(_) => {
                Some(TLSError::BufferTooShort { buffer: "incoming", required: 7 })
            }
            TLSError::BufferTooShort { .. } => Some(TLSError::OutputTooShort { required: 9 }),
            TLSError::OutputTooShort { .. } => Some(TLSError::InvalidForSending("i")),
            TLSError::InvalidForSending(_) => Some(TLSError::InvalidInput("j")),
            TLSError::InvalidInput(_) => Some(TLSError::FinishedMismatch),
            TLSError::FinishedMismatch => Some(TLSError::BinderMismatch),
            TLSError::BinderMismatch => Some(TLSError::SignatureMismatch),
            TLSError::SignatureMismatch => Some(TLSError::BadCertificate("k")),
            TLSError::BadCertificate(_) => Some(TLSError::UnsupportedCertificate("l")),
            TLSError::UnsupportedCertificate(_) => Some(TLSError::CertificateRevoked),
            TLSError::CertificateRevoked => Some(TLSError::CertificateExpired),
            TLSError::CertificateExpired => Some(TLSError::CertificateUnknown("m")),
            TLSError::CertificateUnknown(_) => Some(TLSError::UnknownCA),
            TLSError::UnknownCA => Some(TLSError::Closed),
            TLSError::Closed => Some(TLSError::Truncated),
            TLSError::Truncated => Some(TLSError::KeySchedule("n")),
            TLSError::KeySchedule(_) => Some(TLSError::KeyExchange("o")),
            TLSError::KeyExchange(_) => Some(TLSError::UnexpectedMessage("p")),
            TLSError::UnexpectedMessage(_) => Some(TLSError::RecordOverflow),
            TLSError::RecordOverflow => Some(TLSError::BadRecordMAC),
            TLSError::BadRecordMAC => Some(TLSError::SequenceExhausted),
            TLSError::SequenceExhausted => Some(TLSError::KeyUpdatesExhausted),
            TLSError::KeyUpdatesExhausted => Some(TLSError::RecordProtection("q")),
            TLSError::RecordProtection(_) => Some(TLSError::TicketProtection("r")),
            TLSError::TicketProtection(_) => None,
        }
    }

    // Unreachable through the public API: a connection gives back only the errors it met.
    #[test]
    fn a_failure_gives_back_the_error_it_records() {
        assert_eq!(
            walk(|kind, error| {
                let record = Failure::of(error);
                assert_eq!(
                    record.kind, kind,
                    "{error:?} is not recorded as the kind after the last"
                );
                assert_eq!(record.get(), Some(error));
            }),
            35
        );
        assert_eq!(Failure::NONE.get(), None);
    }

    /// Calls `check` with each variant's place, counted from 1, and an error of it, and
    /// gives the number of variants.
    fn walk(check: impl Fn(usize, TLSError)) -> usize {
        let (mut count, mut next) = (0, Some(FIRST));
        while let Some(error) = next {
            count += 1;
            check(count, error);
            next = after(error);
        }
        count
    }

    /// A record of no variant is of an error, and not of none.
    #[test]
    fn a_failure_of_no_variant_is_an_error() {
        for kind in [walk(|_, _| ()) + 1, usize::MAX] {
            let unknown = Failure { kind, ..Failure::NONE }.get();
            assert!(matches!(unknown, Some(TLSError::InvalidInput(_))), "{unknown:?}");
        }
        // What a variant does not have is not read from the record.
        let record = Failure { kind: 7, text: "unread", number: 5 };
        assert_eq!(record.get(), Some(TLSError::NoApplicationProtocol));
    }
}
