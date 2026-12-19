//! The handshake messages (RFC 9846 Section 4 and Appendix B.3), each as the type its
//! body decodes to and the function that writes it, header included.

use crate::TLSError;
use crate::codec::{Prefix, Reader, Writer};
use crate::codepoint::{
    CipherSuite, CodeList, ExtensionType, HandshakeType, ProtocolVersion, SignatureScheme,
};
use crate::handshake::extensions::{Extensions, ExtensionsWriter, MessageKind};

/// `opaque Random[32]`.
pub const RANDOM_LEN: usize = 32;

/// The `random` that makes a ServerHello a HelloRetryRequest, "the special value of the
/// SHA-256 of "HelloRetryRequest"" (Section 4.2.3).
pub const HELLO_RETRY_REQUEST_RANDOM: [u8; RANDOM_LEN] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

/// The last eight octets of the `random` of a TLS 1.3 server that negotiates TLS 1.2
/// (Section 4.2.3).
const DOWNGRADE_TLS_1_2: [u8; 8] = [0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x01];

/// The same, of one that negotiates TLS 1.1 or below.
const DOWNGRADE_TLS_1_1: [u8; 8] = [0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x00];

/// The longest ServerHello this crate writes or a client of it is sent: one with a session
/// id, a selected pre-shared key and the longest key share.
pub const MAX_SERVER_HELLO_LEN: usize = super::HEADER_LEN
    + 2
    + RANDOM_LEN
    + (1 + 32)
    + 2
    + 1
    + 2
    + (4 + 2)
    + (4 + 2)
    + (4 + 2 + 2 + crate::group::MAX_SERVER_SHARE_LEN);

/// Whether `random` ends in one of the two values by which a server says it negotiated a
/// version before TLS 1.3 (Section 4.2.3), or is the value that marks a
/// HelloRetryRequest: what the random of a TLS 1.3 ServerHello must not be.
pub(crate) fn random_is_reserved(random: &[u8; RANDOM_LEN]) -> bool {
    *random == HELLO_RETRY_REQUEST_RANDOM
        || random.ends_with(&DOWNGRADE_TLS_1_2)
        || random.ends_with(&DOWNGRADE_TLS_1_1)
}

/// What the end of a ServerHello's `random` says the server negotiated, when it is one of
/// the two values of Section 4.2.3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Downgrade {
    /// TLS 1.2.
    TLS12,
    /// TLS 1.1 or below.
    TLS11OrBelow,
}

/// Writes a handshake message: `msg_type`, the `uint24 length`, and what `body` writes.
fn message(
    out: &mut Writer<'_>,
    msg_type: HandshakeType,
    body: impl FnOnce(&mut Writer<'_>) -> Result<(), TLSError>,
) -> Result<(), TLSError> {
    let start = out.len();
    out.u8(msg_type.0)?;
    // The type is taken back with the rest if the body does not fit.
    out.vector(Prefix::U24, 0..=0xFF_FFFF, body).inspect_err(|_| out.truncate(start))
}

/// Writes a block of extensions with its two-octet length, to be within `bounds`.
fn extensions_block(
    out: &mut Writer<'_>,
    message: MessageKind,
    bounds: core::ops::RangeInclusive<usize>,
    extensions: impl FnOnce(&mut ExtensionsWriter<'_, '_>) -> Result<(), TLSError>,
) -> Result<(), TLSError> {
    out.vector(Prefix::U16, bounds, |out| extensions(&mut ExtensionsWriter::new(out, message)))
}

/// ClientHello (Section 4.2.2).
///
/// A hello that does not offer TLS 1.3 decodes too, so that it can be answered with
/// `protocol_version`: see [`offers_tls13`](Self::offers_tls13).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientHello<'a> {
    /// `legacy_version`: 0x0303 in a hello that offers TLS 1.3, which a server holds it to
    /// (RFC 9846 Section 4.2.2). It selects nothing: "servers MUST NOT use the
    /// ClientHello.legacy_version value for version negotiation" (Section 4.3.1).
    pub legacy_version: ProtocolVersion,
    /// `random`.
    pub random: [u8; RANDOM_LEN],
    /// `legacy_session_id`, to be echoed.
    pub legacy_session_id: &'a [u8],
    /// `cipher_suites`.
    pub cipher_suites: CodeList<'a, CipherSuite>,
    /// `legacy_compression_methods`: one octet of zero in a hello that offers TLS 1.3.
    pub legacy_compression_methods: &'a [u8],
    /// `extensions`.
    pub extensions: Extensions<'a>,
}

impl<'a> ClientHello<'a> {
    /// Decodes the body of a `client_hello`.
    ///
    /// # Errors
    /// [`TLSError::Decode`] for a body that is not the structure, and what the
    /// [extensions](crate::handshake::extensions) are refused with. A hello that offers
    /// TLS 1.3 with a `legacy_compression_methods` other than one octet of zero is a
    /// [`TLSError::IllegalParameter`] (Section 4.2.2).
    pub fn decode(body: &'a [u8]) -> Result<Self, TLSError> {
        let mut reader = Reader::new(body);
        let legacy_version = ProtocolVersion(reader.u16()?);
        let random = reader.array()?;
        let legacy_session_id = reader.vector(Prefix::U8, 0..=32)?;
        let cipher_suites = CodeList::new(reader.vector(Prefix::U16, 2..=0xFFFE)?)?;
        let legacy_compression_methods = reader.vector(Prefix::U8, 1..=0xFF)?;
        // "The presence of extensions can be detected by determining whether there are
        // bytes following the compression_methods field at the end of the ClientHello."
        let extensions = if reader.is_empty() {
            Extensions::none(MessageKind::ClientHello)
        } else {
            let block = reader.vector(Prefix::U16, 0..=0xFFFF)?;
            reader.finish()?;
            Extensions::decode(block, MessageKind::ClientHello)?
        };
        let hello = Self {
            legacy_version,
            random,
            legacy_session_id,
            cipher_suites,
            legacy_compression_methods,
            extensions,
        };
        if hello.offers_tls13() {
            // `Extension extensions<7..2^16-1>` holds of any block that offers TLS 1.3:
            // seven octets is `supported_versions` with the one version.
            // "For every TLS 1.3 ClientHello, this list MUST contain exactly one byte, set
            // to zero ... If a TLS 1.3 ClientHello is received with any other value in
            // this field, the server MUST abort the handshake with an "illegal_parameter"
            // alert" (Section 4.2.2).
            if legacy_compression_methods != [0] {
                return Err(TLSError::IllegalParameter("a compression method is offered"));
            }
        }
        Ok(hello)
    }

    /// Whether the hello is a TLS 1.3 one: "A client is considered to be attempting to
    /// negotiate using this specification if the ClientHello contains a
    /// "supported_versions" extension with 0x0304 contained in its body" (Section 9.2).
    pub fn offers_tls13(&self) -> bool {
        self.extensions
            .supported_versions()
            .is_some_and(|versions| versions.contains(ProtocolVersion::TLS_1_3))
    }

    /// The requirements of Section 9.2 on a TLS 1.3 ClientHello: without `pre_shared_key`,
    /// both `signature_algorithms` and `supported_groups`; and `supported_groups` and
    /// `key_share` together or not at all.
    ///
    /// # Errors
    /// [`TLSError::MissingExtension`]: "Servers receiving a ClientHello which does not
    /// conform to these requirements MUST abort the handshake with a "missing_extension"
    /// alert."
    pub fn check_mandatory_extensions(&self) -> Result<(), TLSError> {
        let has = |extension_type| self.extensions.contains(extension_type);
        let groups = has(ExtensionType::SUPPORTED_GROUPS);
        if !has(ExtensionType::PRE_SHARED_KEY)
            && !(has(ExtensionType::SIGNATURE_ALGORITHMS) && groups)
        {
            return Err(TLSError::MissingExtension(
                "signature_algorithms and supported_groups, or pre_shared_key",
            ));
        }
        if groups != has(ExtensionType::KEY_SHARE) {
            return Err(TLSError::MissingExtension("supported_groups and key_share go together"));
        }
        Ok(())
    }

    /// Writes a `client_hello` with `legacy_version` 0x0303 and the one compression
    /// method, null.
    ///
    /// # Errors
    /// [`TLSError::InvalidForSending`] for a value that does not fit its field, what
    /// `extensions` returns, and [`TLSError::OutputTooShort`]; `out` is then as it was.
    pub fn write(
        out: &mut Writer<'_>,
        random: &[u8; RANDOM_LEN],
        legacy_session_id: &[u8],
        cipher_suites: impl IntoIterator<Item = CipherSuite>,
        extensions: impl FnOnce(&mut ExtensionsWriter<'_, '_>) -> Result<(), TLSError>,
    ) -> Result<(), TLSError> {
        message(out, HandshakeType::CLIENT_HELLO, |out| {
            out.u16(ProtocolVersion::TLS_1_2.0)?;
            out.bytes(random)?;
            out.vector(Prefix::U8, 0..=32, |out| out.bytes(legacy_session_id))?;
            out.vector(Prefix::U16, 2..=0xFFFE, |out| {
                cipher_suites.into_iter().try_for_each(|suite| out.u16(suite.0))
            })?;
            out.vector(Prefix::U8, 1..=0xFF, |out| out.u8(0))?;
            extensions_block(out, MessageKind::ClientHello, 8..=0xFFFF, extensions)
        })
    }
}

/// ServerHello, and HelloRetryRequest, which "uses the same structure" (Sections 4.2.3
/// and 4.2.4).
///
/// A hello without `supported_versions`, which is a server choosing an earlier version,
/// decodes too, with its extensions unexamined, so that it can be refused for what it is:
/// see [`selected_version`](Self::selected_version) and [`downgrade`](Self::downgrade).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServerHello<'a> {
    /// `legacy_version`: 0x0303 in a hello that selects TLS 1.3, which a client holds it to
    /// (RFC 9846 Section 4.2.3). It selects nothing: with `supported_versions` there,
    /// "clients MUST ignore the ServerHello.legacy_version value" (Section 4.3.1).
    pub legacy_version: ProtocolVersion,
    /// `random`.
    pub random: [u8; RANDOM_LEN],
    /// `legacy_session_id_echo`, to be compared with what was sent.
    pub legacy_session_id_echo: &'a [u8],
    /// `cipher_suite`.
    pub cipher_suite: CipherSuite,
    /// `legacy_compression_method`: zero in a TLS 1.3 hello.
    pub legacy_compression_method: u8,
    /// `extensions`, read as a HelloRetryRequest's if the hello is one.
    pub extensions: Extensions<'a>,
}

impl<'a> ServerHello<'a> {
    /// Decodes the body of a `server_hello`.
    ///
    /// # Errors
    /// [`TLSError::Decode`] for a body that is not the structure. For a hello with
    /// `supported_versions`: what the [extensions](crate::handshake::extensions) are
    /// refused with, and [`TLSError::IllegalParameter`] for a `legacy_compression_method`
    /// that is not zero (Section 4.2.3).
    pub fn decode(body: &'a [u8]) -> Result<Self, TLSError> {
        let mut reader = Reader::new(body);
        let legacy_version = ProtocolVersion(reader.u16()?);
        let random: [u8; RANDOM_LEN] = reader.array()?;
        let legacy_session_id_echo = reader.vector(Prefix::U8, 0..=32)?;
        let cipher_suite = CipherSuite(reader.u16()?);
        let legacy_compression_method = reader.u8()?;
        // "Upon receiving a message with type server_hello, implementations MUST first
        // examine the Random value and, if it matches this value, process it as described
        // in Section 4.2.4".
        let kind = if random == HELLO_RETRY_REQUEST_RANDOM {
            MessageKind::HelloRetryRequest
        } else {
            MessageKind::ServerHello
        };
        let mut extensions = if reader.is_empty() {
            Extensions::none(kind)
        } else {
            let block = reader.vector(Prefix::U16, 0..=0xFFFF)?;
            reader.finish()?;
            Extensions::decode_syntax(block, kind)?
        };
        if extensions.contains(ExtensionType::SUPPORTED_VERSIONS) {
            // `Extension extensions<6..2^16-1>` holds of any block with the extension in.
            extensions = Extensions::decode(extensions.block(), kind)?;
            // "legacy_compression_method: A single byte which MUST have the value 0."
            if legacy_compression_method != 0 {
                return Err(TLSError::IllegalParameter("a compression method is selected"));
            }
        }
        Ok(Self {
            legacy_version,
            random,
            legacy_session_id_echo,
            cipher_suite,
            legacy_compression_method,
            extensions,
        })
    }

    /// Whether this is a HelloRetryRequest.
    pub fn is_hello_retry_request(&self) -> bool {
        self.extensions.message() == MessageKind::HelloRetryRequest
    }

    /// The version `supported_versions` selects. `None` is a server that negotiated an
    /// earlier version, which "MUST NOT send the "supported_versions" extension" (Section
    /// 4.3.1).
    pub fn selected_version(&self) -> Option<ProtocolVersion> {
        self.extensions.selected_version()
    }

    /// The downgrade signal in `random`, if it holds one. A client that is offered less
    /// than TLS 1.3 "MUST check that the last 8 bytes are not equal to either of these
    /// values" and on a match "MUST abort the handshake with an "illegal_parameter"
    /// alert" (Section 4.2.3).
    pub fn downgrade(&self) -> Option<Downgrade> {
        match self.random.last_chunk::<8>() {
            Some(&DOWNGRADE_TLS_1_2) => Some(Downgrade::TLS12),
            Some(&DOWNGRADE_TLS_1_1) => Some(Downgrade::TLS11OrBelow),
            _ => None,
        }
    }

    /// Writes a `server_hello` with `legacy_version` 0x0303 and the null compression
    /// method. With [`HELLO_RETRY_REQUEST_RANDOM`] as `random` it is a HelloRetryRequest.
    ///
    /// # Errors
    /// As [`ClientHello::write`].
    pub fn write(
        out: &mut Writer<'_>,
        random: &[u8; RANDOM_LEN],
        legacy_session_id_echo: &[u8],
        cipher_suite: CipherSuite,
        extensions: impl FnOnce(&mut ExtensionsWriter<'_, '_>) -> Result<(), TLSError>,
    ) -> Result<(), TLSError> {
        message(out, HandshakeType::SERVER_HELLO, |out| {
            out.u16(ProtocolVersion::TLS_1_2.0)?;
            out.bytes(random)?;
            out.vector(Prefix::U8, 0..=32, |out| out.bytes(legacy_session_id_echo))?;
            out.u16(cipher_suite.0)?;
            out.u8(0)?;
            extensions_block(out, MessageKind::ServerHello, 6..=0xFFFF, extensions)
        })
    }
}

/// EncryptedExtensions (Section 4.4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncryptedExtensions<'a> {
    /// `extensions`.
    pub extensions: Extensions<'a>,
}

impl<'a> EncryptedExtensions<'a> {
    /// Decodes the body of an `encrypted_extensions`.
    ///
    /// # Errors
    /// [`TLSError::Decode`], and what the [extensions](crate::handshake::extensions) are
    /// refused with: "The client MUST check EncryptedExtensions for the presence of any
    /// forbidden extensions and if any are found MUST abort the handshake with an
    /// "illegal_parameter" alert."
    pub fn decode(body: &'a [u8]) -> Result<Self, TLSError> {
        let mut reader = Reader::new(body);
        let block = reader.vector(Prefix::U16, 0..=0xFFFF)?;
        reader.finish()?;
        Ok(Self { extensions: Extensions::decode(block, MessageKind::EncryptedExtensions)? })
    }

    /// Writes an `encrypted_extensions`.
    ///
    /// # Errors
    /// As [`ClientHello::write`].
    pub fn write(
        out: &mut Writer<'_>,
        extensions: impl FnOnce(&mut ExtensionsWriter<'_, '_>) -> Result<(), TLSError>,
    ) -> Result<(), TLSError> {
        message(out, HandshakeType::ENCRYPTED_EXTENSIONS, |out| {
            extensions_block(out, MessageKind::EncryptedExtensions, 0..=0xFFFF, extensions)
        })
    }
}

/// CertificateRequest (Section 4.4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CertificateRequest<'a> {
    /// `certificate_request_context`, to be echoed in the Certificate that answers.
    pub certificate_request_context: &'a [u8],
    /// `extensions`, with `signature_algorithms` among them.
    pub extensions: Extensions<'a>,
}

impl<'a> CertificateRequest<'a> {
    /// Decodes the body of a `certificate_request`.
    ///
    /// # Errors
    /// [`TLSError::Decode`], what the [extensions](crate::handshake::extensions) are
    /// refused with, and [`TLSError::MissingExtension`] without `signature_algorithms`:
    /// "The "signature_algorithms" extension MUST be specified".
    pub fn decode(body: &'a [u8]) -> Result<Self, TLSError> {
        let mut reader = Reader::new(body);
        let certificate_request_context = reader.vector(Prefix::U8, 0..=0xFF)?;
        let block = reader.vector(Prefix::U16, 0..=0xFFFF)?;
        reader.finish()?;
        let extensions = Extensions::decode(block, MessageKind::CertificateRequest)?;
        if !extensions.contains(ExtensionType::SIGNATURE_ALGORITHMS) {
            return Err(TLSError::MissingExtension("signature_algorithms"));
        }
        Ok(Self { certificate_request_context, extensions })
    }

    /// Writes a `certificate_request`.
    ///
    /// # Errors
    /// As [`ClientHello::write`].
    pub fn write(
        out: &mut Writer<'_>,
        certificate_request_context: &[u8],
        extensions: impl FnOnce(&mut ExtensionsWriter<'_, '_>) -> Result<(), TLSError>,
    ) -> Result<(), TLSError> {
        message(out, HandshakeType::CERTIFICATE_REQUEST, |out| {
            out.vector(Prefix::U8, 0..=0xFF, |out| out.bytes(certificate_request_context))?;
            extensions_block(out, MessageKind::CertificateRequest, 0..=0xFFFF, extensions)
        })
    }
}

/// A `CertificateEntry` (Section 4.5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CertificateEntry<'a> {
    /// `cert_data`: a DER-encoded X.509 certificate, not examined here.
    pub cert_data: &'a [u8],
    /// The entry's `extensions`.
    pub extensions: Extensions<'a>,
}

/// `CertificateEntry`: `opaque cert_data<1..2^24-1>; Extension extensions<0..2^16-1>`.
fn certificate_entry<'a>(reader: &mut Reader<'a>) -> Result<CertificateEntry<'a>, TLSError> {
    let cert_data = reader.vector(Prefix::U24, 1..=0xFF_FFFF)?;
    let block = reader.vector(Prefix::U16, 0..=0xFFFF)?;
    Ok(CertificateEntry {
        cert_data,
        extensions: Extensions::decode(block, MessageKind::Certificate)?,
    })
}

/// Certificate (Section 4.5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Certificate<'a> {
    /// `certificate_request_context`: that of the request this answers, and empty from a
    /// server.
    pub certificate_request_context: &'a [u8],
    certificate_list: &'a [u8],
}

impl<'a> Certificate<'a> {
    /// Decodes the body of a `certificate`.
    ///
    /// # Errors
    /// [`TLSError::Decode`], and what an entry's
    /// [extensions](crate::handshake::extensions) are refused with.
    pub fn decode(body: &'a [u8]) -> Result<Self, TLSError> {
        let mut reader = Reader::new(body);
        let certificate_request_context = reader.vector(Prefix::U8, 0..=0xFF)?;
        let certificate_list = reader.vector(Prefix::U24, 0..=0xFF_FFFF)?;
        reader.finish()?;
        let mut rest = Reader::new(certificate_list);
        while !rest.is_empty() {
            certificate_entry(&mut rest)?;
        }
        Ok(Self { certificate_request_context, certificate_list })
    }

    /// The entries, the sender's own certificate first.
    pub fn entries(&self) -> impl Iterator<Item = CertificateEntry<'a>> + use<'a> {
        let mut rest = Reader::new(self.certificate_list);
        core::iter::from_fn(
            move || {
                if rest.is_empty() { None } else { certificate_entry(&mut rest).ok() }
            },
        )
    }

    /// Whether there are no entries: from a client, that it has no certificate to offer;
    /// from a server, a `decode_error` (Section 4.5.1.3).
    pub const fn is_empty(&self) -> bool {
        self.certificate_list.is_empty()
    }

    /// Writes a `certificate`, whose entries `entries` writes.
    ///
    /// # Errors
    /// As [`ClientHello::write`].
    pub fn write(
        out: &mut Writer<'_>,
        certificate_request_context: &[u8],
        entries: impl FnOnce(&mut CertificateListWriter<'_, '_>) -> Result<(), TLSError>,
    ) -> Result<(), TLSError> {
        message(out, HandshakeType::CERTIFICATE, |out| {
            out.vector(Prefix::U8, 0..=0xFF, |out| out.bytes(certificate_request_context))?;
            out.vector(Prefix::U24, 0..=0xFF_FFFF, |out| {
                entries(&mut CertificateListWriter { out })
            })
        })
    }
}

/// Writes the entries of a Certificate being encoded.
#[derive(Debug)]
pub struct CertificateListWriter<'w, 'b> {
    out: &'w mut Writer<'b>,
}

impl CertificateListWriter<'_, '_> {
    /// An entry: a certificate and its extensions.
    ///
    /// # Errors
    /// As [`ClientHello::write`].
    pub fn entry(
        &mut self,
        cert_data: &[u8],
        extensions: impl FnOnce(&mut ExtensionsWriter<'_, '_>) -> Result<(), TLSError>,
    ) -> Result<(), TLSError> {
        self.out.vector(Prefix::U24, 1..=0xFF_FFFF, |out| out.bytes(cert_data))?;
        extensions_block(self.out, MessageKind::Certificate, 0..=0xFFFF, extensions)
    }
}

/// CertificateVerify (Section 4.5.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CertificateVerify<'a> {
    /// `algorithm`.
    pub algorithm: SignatureScheme,
    /// `signature`, the scheme's to read.
    pub signature: &'a [u8],
}

impl<'a> CertificateVerify<'a> {
    /// Decodes the body of a `certificate_verify`.
    ///
    /// # Errors
    /// [`TLSError::Decode`].
    pub fn decode(body: &'a [u8]) -> Result<Self, TLSError> {
        let mut reader = Reader::new(body);
        let algorithm = SignatureScheme(reader.u16()?);
        let signature = reader.vector(Prefix::U16, 0..=0xFFFF)?;
        reader.finish()?;
        Ok(Self { algorithm, signature })
    }

    /// Writes a `certificate_verify`.
    ///
    /// # Errors
    /// As [`ClientHello::write`].
    pub fn write(
        out: &mut Writer<'_>,
        algorithm: SignatureScheme,
        signature: &[u8],
    ) -> Result<(), TLSError> {
        message(out, HandshakeType::CERTIFICATE_VERIFY, |out| {
            out.u16(algorithm.0)?;
            out.vector(Prefix::U16, 0..=0xFFFF, |out| out.bytes(signature))
        })
    }

    /// Writes a `certificate_verify` whose signature `sign` makes where it goes: it is
    /// given `max_len` octets and returns the length of the signature it wrote at the
    /// front of them. An ML-DSA signature is some kilobytes, and is not copied.
    ///
    /// # Errors
    /// As [`ClientHello::write`], with what `sign` returns, and
    /// [`TLSError::OutputTooShort`] if `max_len` octets do not fit.
    pub fn write_with(
        out: &mut Writer<'_>,
        algorithm: SignatureScheme,
        max_len: usize,
        sign: impl FnOnce(&mut [u8]) -> Result<usize, TLSError>,
    ) -> Result<(), TLSError> {
        message(out, HandshakeType::CERTIFICATE_VERIFY, |out| {
            out.u16(algorithm.0)?;
            out.vector(Prefix::U16, 0..=0xFFFF, |out| out.bytes_with(max_len, sign))
        })
    }
}

/// Finished (Section 4.5.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Finished<'a> {
    /// `verify_data`: the whole body. Its length is the handshake's hash's, which is for
    /// whoever verifies it to hold it to.
    pub verify_data: &'a [u8],
}

impl<'a> Finished<'a> {
    /// The body of a `finished`.
    pub const fn decode(body: &'a [u8]) -> Self {
        Self { verify_data: body }
    }

    /// Writes a `finished`.
    ///
    /// # Errors
    /// As [`ClientHello::write`].
    pub fn write(out: &mut Writer<'_>, verify_data: &[u8]) -> Result<(), TLSError> {
        message(out, HandshakeType::FINISHED, |out| out.bytes(verify_data))
    }
}

/// NewSessionTicket (Section 4.7.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NewSessionTicket<'a> {
    /// `ticket_lifetime`, in seconds.
    pub ticket_lifetime: u32,
    /// `ticket_age_add`.
    pub ticket_age_add: u32,
    /// `ticket_nonce`.
    pub ticket_nonce: &'a [u8],
    /// `ticket`.
    pub ticket: &'a [u8],
    /// `extensions`.
    pub extensions: Extensions<'a>,
}

impl<'a> NewSessionTicket<'a> {
    /// Decodes the body of a `new_session_ticket`.
    ///
    /// # Errors
    /// [`TLSError::Decode`], and what the [extensions](crate::handshake::extensions) are
    /// refused with.
    pub fn decode(body: &'a [u8]) -> Result<Self, TLSError> {
        let mut reader = Reader::new(body);
        let ticket_lifetime = reader.u32()?;
        let ticket_age_add = reader.u32()?;
        let ticket_nonce = reader.vector(Prefix::U8, 0..=0xFF)?;
        let ticket = reader.vector(Prefix::U16, 1..=0xFFFF)?;
        let block = reader.vector(Prefix::U16, 0..=0xFFFF)?;
        reader.finish()?;
        let extensions = Extensions::decode(block, MessageKind::NewSessionTicket)?;
        Ok(Self { ticket_lifetime, ticket_age_add, ticket_nonce, ticket, extensions })
    }

    /// Writes a `new_session_ticket`.
    ///
    /// # Errors
    /// As [`ClientHello::write`].
    pub fn write(
        out: &mut Writer<'_>,
        ticket_lifetime: u32,
        ticket_age_add: u32,
        ticket_nonce: &[u8],
        ticket: &[u8],
        extensions: impl FnOnce(&mut ExtensionsWriter<'_, '_>) -> Result<(), TLSError>,
    ) -> Result<(), TLSError> {
        message(out, HandshakeType::NEW_SESSION_TICKET, |out| {
            out.u32(ticket_lifetime)?;
            out.u32(ticket_age_add)?;
            out.vector(Prefix::U8, 0..=0xFF, |out| out.bytes(ticket_nonce))?;
            out.vector(Prefix::U16, 1..=0xFFFF, |out| out.bytes(ticket))?;
            extensions_block(out, MessageKind::NewSessionTicket, 0..=0xFFFF, extensions)
        })
    }

    /// Writes a `new_session_ticket` with no extensions, whose ticket `ticket` makes
    /// where it goes: it is given the room there is and returns how much of it the
    /// ticket is.
    ///
    /// # Errors
    /// As [`ClientHello::write`], and what `ticket` returns.
    pub(crate) fn write_with(
        out: &mut Writer<'_>,
        ticket_lifetime: u32,
        ticket_age_add: u32,
        ticket_nonce: &[u8],
        ticket: impl FnOnce(&mut [u8]) -> Result<usize, TLSError>,
    ) -> Result<(), TLSError> {
        message(out, HandshakeType::NEW_SESSION_TICKET, |out| {
            out.u32(ticket_lifetime)?;
            out.u32(ticket_age_add)?;
            out.vector(Prefix::U8, 0..=0xFF, |out| out.bytes(ticket_nonce))?;
            out.vector(Prefix::U16, 1..=0xFFFF, |out| {
                // What is left, less the length of the extensions after it.
                let room = out.room().saturating_sub(2).min(0xFFFF);
                if room == 0 {
                    return Err(TLSError::OutputTooShort { required: out.len() + 3 });
                }
                out.bytes_with(room, ticket)
            })?;
            extensions_block(out, MessageKind::NewSessionTicket, 0..=0xFFFF, |_| Ok(()))
        })
    }
}

/// KeyUpdate (Section 4.7.3), which is its `request_update`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyUpdate {
    /// `update_not_requested(0)`.
    NotRequested,
    /// `update_requested(1)`: the receiver is to send a KeyUpdate of its own.
    Requested,
}

impl KeyUpdate {
    /// Decodes the body of a `key_update`.
    ///
    /// # Errors
    /// [`TLSError::Decode`], and [`TLSError::IllegalParameter`] for a value that is
    /// neither: "If an implementation receives any other value, it MUST terminate the
    /// connection with an "illegal_parameter" alert."
    pub fn decode(body: &[u8]) -> Result<Self, TLSError> {
        let mut reader = Reader::new(body);
        let request_update = reader.u8()?;
        reader.finish()?;
        match request_update {
            0 => Ok(KeyUpdate::NotRequested),
            1 => Ok(KeyUpdate::Requested),
            _ => Err(TLSError::IllegalParameter("a KeyUpdate request that is neither value")),
        }
    }

    /// Writes a `key_update`.
    ///
    /// # Errors
    /// [`TLSError::OutputTooShort`]; `out` is then as it was.
    pub fn write(self, out: &mut Writer<'_>) -> Result<(), TLSError> {
        message(out, HandshakeType::KEY_UPDATE, |out| {
            out.u8(match self {
                KeyUpdate::NotRequested => 0,
                KeyUpdate::Requested => 1,
            })
        })
    }
}
