//! Extensions (RFC 9846 Section 4.3): a block of them as it is read from a message, and
//! the writer a message's extensions are written through.
//!
//! A block is checked once, when its message is decoded, and what it then gives out comes
//! from the checked octets. The checks are those that need nothing but the message:
//!
//! - an extension this crate knows, in a message Section 4.3's table does not list it for,
//!   is `illegal_parameter`;
//! - an extension this crate does not know is kept, in every message, and is there to
//!   [`iter`](Extensions::iter) and [`get`](Extensions::get): a caller may have sent one
//!   through [`ExtensionsWriter::raw`] that the peer answers;
//! - two extensions of one type are `illegal_parameter`, of any type, in a block with at
//!   most [`MAX_UNLISTED_EXTENSIONS`] extensions of the types 64 and over; a block with
//!   more is refused as over a limit ([`TLSError::LimitExceeded`]);
//! - `pre_shared_key` anywhere but last in a ClientHello is `illegal_parameter` (Section
//!   4.3.11), and so is one whose binders are not one for each identity;
//! - `max_fragment_length` and `record_size_limit` together in EncryptedExtensions are
//!   `illegal_parameter` (RFC 8449 Section 5);
//! - the contents of the extensions read here are well formed for the message they are in.
//!
//! What depends on what was offered or chosen is the state machines': that a selected
//! value was offered, which extensions a handshake cannot do without, and that every
//! extension of a ServerHello, HelloRetryRequest, EncryptedExtensions or Certificate, as
//! [`types`](Extensions::types) lists them, answers one that was sent: "Upon receiving
//! such an extension, an endpoint MUST abort the handshake with an "unsupported_extension"
//! alert" (Section 4.3), a HelloRetryRequest's `cookie` excepted.

use crate::TLSError;
use crate::codec::{Prefix, Reader, Writer};
use crate::codepoint::{CodeList, ExtensionType, NamedGroup, ProtocolVersion, SignatureScheme};

/// The most extensions of the types 64 and over that one block may hold and be decoded.
/// The types below 64, every type this crate knows among them, are not counted.
pub const MAX_UNLISTED_EXTENSIONS: usize = 64;

/// The messages that carry extensions, as Section 4.3's table tells them apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageKind {
    /// ClientHello (CH).
    ClientHello,
    /// ServerHello (SH).
    ServerHello,
    /// HelloRetryRequest (HRR).
    HelloRetryRequest,
    /// EncryptedExtensions (EE).
    EncryptedExtensions,
    /// CertificateRequest (CR).
    CertificateRequest,
    /// A CertificateEntry of a Certificate (CT).
    Certificate,
    /// NewSessionTicket (NST).
    NewSessionTicket,
}

use MessageKind::{
    Certificate as CT, CertificateRequest as CR, ClientHello as CH, EncryptedExtensions as EE,
    HelloRetryRequest as HRR, NewSessionTicket as NST, ServerHello as SH,
};

/// The messages an extension this crate knows may appear in: its row of the table of
/// RFC 9846 Section 4.3, and for the two the table leaves out, `max_fragment_length` and
/// `signed_certificate_timestamp`, the "TLS 1.3" column of the IANA registry of extension
/// types. `None` for any other type, the table's other rows (`compress_certificate`,
/// `encrypted_client_hello` and the rest) among them: an extension that is not known is
/// not placed.
const fn placement(extension_type: ExtensionType) -> Option<&'static [MessageKind]> {
    Some(match extension_type {
        ExtensionType::SERVER_NAME => &[CH, EE, CR],
        ExtensionType::MAX_FRAGMENT_LENGTH
        | ExtensionType::SUPPORTED_GROUPS
        | ExtensionType::USE_SRTP
        | ExtensionType::HEARTBEAT
        | ExtensionType::APPLICATION_LAYER_PROTOCOL_NEGOTIATION
        | ExtensionType::CLIENT_CERTIFICATE_TYPE
        | ExtensionType::SERVER_CERTIFICATE_TYPE
        | ExtensionType::RECORD_SIZE_LIMIT => &[CH, EE],
        ExtensionType::STATUS_REQUEST | ExtensionType::SIGNED_CERTIFICATE_TIMESTAMP => {
            &[CH, CR, CT]
        }
        ExtensionType::SIGNATURE_ALGORITHMS
        | ExtensionType::CERTIFICATE_AUTHORITIES
        | ExtensionType::SIGNATURE_ALGORITHMS_CERT => &[CH, CR],
        ExtensionType::PADDING
        | ExtensionType::PSK_KEY_EXCHANGE_MODES
        | ExtensionType::POST_HANDSHAKE_AUTH => &[CH],
        ExtensionType::KEY_SHARE | ExtensionType::SUPPORTED_VERSIONS => &[CH, SH, HRR],
        ExtensionType::PRE_SHARED_KEY => &[CH, SH],
        ExtensionType::EARLY_DATA => &[CH, EE, NST],
        ExtensionType::COOKIE => &[CH, HRR],
        ExtensionType::OID_FILTERS => &[CR],
        _ => return None,
    })
}

/// One extension: its type and its `extension_data`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Extension<'a> {
    /// `extension_type`.
    pub extension_type: ExtensionType,
    /// `extension_data`, as it was sent.
    pub data: &'a [u8],
}

/// A `KeyShareEntry` (Section 4.3.8). The key exchange is the group's to read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyShareEntry<'a> {
    /// `group`.
    pub group: NamedGroup,
    /// `key_exchange`.
    pub key_exchange: &'a [u8],
}

/// The `client_shares` of a ClientHello's `key_share`, in the client's order of
/// preference. It may be empty: "Clients MAY send an empty client_shares list to request
/// group selection from the server" (Section 4.3.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyShares<'a> {
    entries: &'a [u8],
}

impl<'a> KeyShares<'a> {
    fn decode(data: &'a [u8]) -> Result<Self, TLSError> {
        let mut reader = Reader::new(data);
        let entries = reader.vector(Prefix::U16, 0..=0xFFFF)?;
        reader.finish()?;
        let mut rest = Reader::new(entries);
        while !rest.is_empty() {
            key_share_entry(&mut rest)?;
        }
        Ok(Self { entries })
    }

    /// The shares, first preference first.
    pub fn iter(&self) -> impl Iterator<Item = KeyShareEntry<'a>> + use<'a> {
        let mut rest = Reader::new(self.entries);
        core::iter::from_fn(move || key_share_entry(&mut rest).ok())
    }

    /// The first share for `group`.
    pub fn find(&self, group: NamedGroup) -> Option<KeyShareEntry<'a>> {
        self.iter().find(|entry| entry.group == group)
    }

    /// Whether there are no shares.
    pub const fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// `KeyShareEntry`: `NamedGroup group; opaque key_exchange<1..2^16-1>`.
fn key_share_entry<'a>(reader: &mut Reader<'a>) -> Result<KeyShareEntry<'a>, TLSError> {
    let group = NamedGroup(reader.u16()?);
    let key_exchange = reader.vector(Prefix::U16, 1..=0xFFFF)?;
    Ok(KeyShareEntry { group, key_exchange })
}

/// `PskKeyExchangeMode` (Section 4.3.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PskKeyExchangeMode(pub u8);

impl PskKeyExchangeMode {
    /// `psk_ke(0)`: "PSK-only key establishment".
    pub const PSK_KE: Self = Self(0);
    /// `psk_dhe_ke(1)`: "PSK with asymmetric key establishment".
    pub const PSK_DHE_KE: Self = Self(1);
}

/// The `ke_modes` of a ClientHello's `psk_key_exchange_modes` (Section 4.3.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PskKeyExchangeModes<'a> {
    modes: &'a [u8],
}

impl<'a> PskKeyExchangeModes<'a> {
    /// `PskKeyExchangeMode ke_modes<1..255>`.
    fn decode(data: &'a [u8]) -> Result<Self, TLSError> {
        let mut reader = Reader::new(data);
        let modes = reader.vector(Prefix::U8, 1..=255)?;
        reader.finish()?;
        Ok(Self { modes })
    }

    /// The modes, in the order they were sent.
    pub fn iter(&self) -> impl Iterator<Item = PskKeyExchangeMode> + use<'a> {
        self.modes.iter().map(|mode| PskKeyExchangeMode(*mode))
    }

    /// Whether `mode` is among them.
    pub fn contains(&self, mode: PskKeyExchangeMode) -> bool {
        self.modes.contains(&mode.0)
    }
}

/// A `PskIdentity` (Section 4.3.11).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PskIdentity<'a> {
    /// `identity`: a ticket, or the label of a key established externally.
    pub identity: &'a [u8],
    /// `obfuscated_ticket_age`.
    pub obfuscated_ticket_age: u32,
}

/// The `OfferedPsks` of a ClientHello's `pre_shared_key` (Section 4.3.11): identities,
/// and a binder for each, in the same order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OfferedPsks<'a> {
    identities: &'a [u8],
    binders: &'a [u8],
}

impl<'a> OfferedPsks<'a> {
    fn decode(data: &'a [u8]) -> Result<Self, TLSError> {
        let mut reader = Reader::new(data);
        // `PskIdentity identities<7..2^16-1>`.
        let identities = reader.vector(Prefix::U16, 7..=0xFFFF)?;
        // `PskBinderEntry binders<33..2^16-1>`.
        let binders = reader.vector(Prefix::U16, 33..=0xFFFF)?;
        reader.finish()?;
        let mut identity_count = 0usize;
        let mut rest = Reader::new(identities);
        while !rest.is_empty() {
            psk_identity(&mut rest)?;
            identity_count += 1;
        }
        let mut binder_count = 0usize;
        let mut rest = Reader::new(binders);
        while !rest.is_empty() {
            psk_binder_entry(&mut rest)?;
            binder_count += 1;
        }
        // "binders: A series of HMAC values, one for each value in the identities list
        // and in the same order": with another number of them the two fields are
        // "inconsistent" (Section 6.2, illegal_parameter).
        if identity_count != binder_count {
            return Err(TLSError::IllegalParameter("the binders are not one for each identity"));
        }
        Ok(Self { identities, binders })
    }

    /// The identities, in the order they were sent.
    pub fn identities(&self) -> impl Iterator<Item = PskIdentity<'a>> + use<'a> {
        let mut rest = Reader::new(self.identities);
        core::iter::from_fn(
            move || {
                if rest.is_empty() { None } else { psk_identity(&mut rest).ok() }
            },
        )
    }

    /// The binders, each the one of the identity at its place.
    pub fn binders(&self) -> impl Iterator<Item = &'a [u8]> + use<'a> {
        let mut rest = Reader::new(self.binders);
        core::iter::from_fn(
            move || {
                if rest.is_empty() { None } else { psk_binder_entry(&mut rest).ok() }
            },
        )
    }

    /// The length of the `binders` field as it was sent, its two octets of length
    /// included. The field is where the ClientHello ends, `pre_shared_key` being its last
    /// extension, so a ClientHello without that many octets at its end is the
    /// `Truncate(ClientHello)` a binder is over: "all of the ClientHello but not the
    /// binders list itself" (Section 4.3.11.2).
    pub const fn binders_len(&self) -> usize {
        2 + self.binders.len()
    }
}

/// `PskIdentity`: `opaque identity<1..2^16-1>; uint32 obfuscated_ticket_age`.
fn psk_identity<'a>(reader: &mut Reader<'a>) -> Result<PskIdentity<'a>, TLSError> {
    let identity = reader.vector(Prefix::U16, 1..=0xFFFF)?;
    let obfuscated_ticket_age = reader.u32()?;
    Ok(PskIdentity { identity, obfuscated_ticket_age })
}

/// `opaque PskBinderEntry<32..255>`.
fn psk_binder_entry<'a>(reader: &mut Reader<'a>) -> Result<&'a [u8], TLSError> {
    reader.vector(Prefix::U8, 32..=255)
}

/// The `protocol_name_list` of an ALPN extension (RFC 7301 Section 3.1), in the sender's
/// order of preference.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProtocolNames<'a> {
    names: &'a [u8],
}

impl<'a> ProtocolNames<'a> {
    /// `opaque ProtocolName<1..2^8-1>; ProtocolName protocol_name_list<2..2^16-1>`.
    fn decode(data: &'a [u8]) -> Result<Self, TLSError> {
        let mut reader = Reader::new(data);
        let names = reader.vector(Prefix::U16, 2..=0xFFFF)?;
        reader.finish()?;
        let mut rest = Reader::new(names);
        while !rest.is_empty() {
            rest.vector(Prefix::U8, 1..=0xFF)?;
        }
        Ok(Self { names })
    }

    /// The names, first preference first.
    pub fn iter(&self) -> impl Iterator<Item = &'a [u8]> + use<'a> {
        let mut rest = Reader::new(self.names);
        core::iter::from_fn(move || {
            if rest.is_empty() { None } else { rest.vector(Prefix::U8, 1..=0xFF).ok() }
        })
    }
}

/// The `authorities` of a `certificate_authorities` extension (Section 4.3.4): "A list of
/// the distinguished names \[X501\] of acceptable certificate authorities, represented in
/// DER-encoded \[X690\] format", which are not examined here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DistinguishedNames<'a> {
    names: &'a [u8],
}

impl<'a> DistinguishedNames<'a> {
    /// `opaque DistinguishedName<1..2^16-1>; DistinguishedName authorities<3..2^16-1>`.
    fn decode(data: &'a [u8]) -> Result<Self, TLSError> {
        let mut reader = Reader::new(data);
        let names = reader.vector(Prefix::U16, 3..=0xFFFF)?;
        reader.finish()?;
        let mut rest = Reader::new(names);
        while !rest.is_empty() {
            rest.vector(Prefix::U16, 1..=0xFFFF)?;
        }
        Ok(Self { names })
    }

    /// The names, each the encoding of one.
    pub fn iter(&self) -> impl Iterator<Item = &'a [u8]> + use<'a> {
        let mut rest = Reader::new(self.names);
        core::iter::from_fn(move || {
            if rest.is_empty() { None } else { rest.vector(Prefix::U16, 1..=0xFFFF).ok() }
        })
    }
}

/// `ServerNameList` (RFC 6066 Section 3), giving the `host_name` entry if there is one.
fn server_name_list(data: &[u8]) -> Result<Option<&[u8]>, TLSError> {
    const HOST_NAME: u8 = 0;
    let mut reader = Reader::new(data);
    let mut list = Reader::new(reader.vector(Prefix::U16, 1..=0xFFFF)?);
    reader.finish()?;
    let mut seen = [false; 256];
    let mut host_name = None;
    while !list.is_empty() {
        let name_type = list.u8()?;
        // `opaque HostName<1..2^16-1>`, and of any other type: "all future data structures
        // associated with new NameTypes MUST begin with a 16-bit length field".
        let floor = if name_type == HOST_NAME { 1 } else { 0 };
        let name = list.vector(Prefix::U16, floor..=0xFFFF)?;
        // "The ServerNameList MUST NOT contain more than one name of the same name_type."
        match seen.get_mut(usize::from(name_type)) {
            Some(seen) if !*seen => *seen = true,
            _ => return Err(TLSError::IllegalParameter("two server names of one type")),
        }
        if name_type == HOST_NAME {
            host_name = Some(name);
        }
    }
    Ok(host_name)
}

/// The contents of a vector of code points that is the whole of `data`.
fn code_list<'a, T: From<u16> + PartialEq>(
    data: &'a [u8],
    prefix: Prefix,
    bounds: core::ops::RangeInclusive<usize>,
) -> Result<CodeList<'a, T>, TLSError> {
    let mut reader = Reader::new(data);
    let list = reader.vector(prefix, bounds)?;
    reader.finish()?;
    CodeList::new(list)
}

/// `ProtocolVersion versions<2..254>` (Section 4.3.1).
fn versions(data: &[u8]) -> Result<CodeList<'_, ProtocolVersion>, TLSError> {
    code_list(data, Prefix::U8, 2..=254)
}

/// `SignatureScheme supported_signature_algorithms<2..2^16-2>` (Section 4.3.3).
fn signature_schemes(data: &[u8]) -> Result<CodeList<'_, SignatureScheme>, TLSError> {
    code_list(data, Prefix::U16, 2..=0xFFFE)
}

/// `NamedGroup named_group_list<2..2^16-1>` (Section 4.3.7).
fn named_groups(data: &[u8]) -> Result<CodeList<'_, NamedGroup>, TLSError> {
    code_list(data, Prefix::U16, 2..=0xFFFF)
}

/// A `uint32` that is the whole of `data`.
fn only_u32(data: &[u8]) -> Result<u32, TLSError> {
    let mut reader = Reader::new(data);
    let value = reader.u32()?;
    reader.finish()?;
    Ok(value)
}

/// A `uint16` that is the whole of `data`.
fn only_u16(data: &[u8]) -> Result<u16, TLSError> {
    let mut reader = Reader::new(data);
    let value = reader.u16()?;
    reader.finish()?;
    Ok(value)
}

/// `KeyShareServerHello`: one `KeyShareEntry`.
fn server_key_share(data: &[u8]) -> Result<KeyShareEntry<'_>, TLSError> {
    let mut reader = Reader::new(data);
    let entry = key_share_entry(&mut reader)?;
    reader.finish()?;
    Ok(entry)
}

/// `opaque cookie<1..2^16-1>` (Section 4.3.2).
fn cookie(data: &[u8]) -> Result<&[u8], TLSError> {
    let mut reader = Reader::new(data);
    let cookie = reader.vector(Prefix::U16, 1..=0xFFFF)?;
    reader.finish()?;
    Ok(cookie)
}

/// `uint16 RecordSizeLimit` (RFC 8449 Section 4): "Endpoints MUST NOT send a
/// "record_size_limit" extension with a value smaller than 64. An endpoint MUST treat
/// receipt of a smaller value as a fatal error and generate an "illegal_parameter" alert."
fn record_size_limit(data: &[u8]) -> Result<u16, TLSError> {
    let limit = only_u16(data)?;
    if limit < 64 {
        return Err(TLSError::IllegalParameter("a record size limit under 64"));
    }
    Ok(limit)
}

/// The one name of a server's ALPN extension: "the "ProtocolNameList" MUST contain
/// exactly one "ProtocolName"" (RFC 7301 Section 3.1).
fn selected_protocol(data: &[u8]) -> Result<&[u8], TLSError> {
    let mut names = ProtocolNames::decode(data)?.iter();
    match (names.next(), names.next()) {
        (Some(name), None) => Ok(name),
        _ => Err(TLSError::IllegalParameter("a server's ALPN extension names one protocol")),
    }
}

/// An extension with no data: a server's `server_name` ("The "extension_data" field of
/// this extension SHALL be empty", RFC 6066 Section 3), and `struct {} Empty`.
const fn empty(data: &[u8]) -> Result<(), TLSError> {
    if data.is_empty() { Ok(()) } else { Err(TLSError::Decode("an empty extension has data")) }
}

/// Checks the contents of an extension this module reads, for the message it is in.
fn check_contents(extension: Extension<'_>, message: MessageKind) -> Result<(), TLSError> {
    let data = extension.data;
    match (extension.extension_type, message) {
        (ExtensionType::SERVER_NAME, CH) => server_name_list(data).map(drop),
        (ExtensionType::SERVER_NAME, EE) => empty(data),
        (ExtensionType::SUPPORTED_VERSIONS, CH) => versions(data).map(drop),
        (ExtensionType::SUPPORTED_VERSIONS, SH | HRR) => only_u16(data).map(drop),
        (ExtensionType::SIGNATURE_ALGORITHMS | ExtensionType::SIGNATURE_ALGORITHMS_CERT, _) => {
            signature_schemes(data).map(drop)
        }
        (ExtensionType::SUPPORTED_GROUPS, _) => named_groups(data).map(drop),
        (ExtensionType::KEY_SHARE, CH) => KeyShares::decode(data).map(drop),
        (ExtensionType::KEY_SHARE, SH) => server_key_share(data).map(drop),
        (ExtensionType::KEY_SHARE, HRR) => only_u16(data).map(drop),
        (ExtensionType::COOKIE, _) => cookie(data).map(drop),
        (ExtensionType::CERTIFICATE_AUTHORITIES, _) => DistinguishedNames::decode(data).map(drop),
        (ExtensionType::APPLICATION_LAYER_PROTOCOL_NEGOTIATION, CH) => {
            ProtocolNames::decode(data).map(drop)
        }
        (ExtensionType::APPLICATION_LAYER_PROTOCOL_NEGOTIATION, EE) => {
            selected_protocol(data).map(drop)
        }
        (ExtensionType::RECORD_SIZE_LIMIT, _) => record_size_limit(data).map(drop),
        // `EarlyDataIndication` (Section 4.3.10): "case new_session_ticket: uint32
        // max_early_data_size; case client_hello: Empty; case encrypted_extensions: Empty".
        (ExtensionType::EARLY_DATA, NST) => only_u32(data).map(drop),
        (ExtensionType::EARLY_DATA, _) => empty(data),
        // `PreSharedKeyExtension` (Section 4.3.11): "case client_hello: OfferedPsks; case
        // server_hello: uint16 selected_identity".
        (ExtensionType::PRE_SHARED_KEY, CH) => OfferedPsks::decode(data).map(drop),
        (ExtensionType::PRE_SHARED_KEY, SH) => only_u16(data).map(drop),
        (ExtensionType::PSK_KEY_EXCHANGE_MODES, CH) => PskKeyExchangeModes::decode(data).map(drop),
        // `struct {} PostHandshakeAuth` (Section 4.3.6).
        (ExtensionType::POST_HANDSHAKE_AUTH, CH) => empty(data),
        _ => Ok(()),
    }
}

/// `Extension`: `ExtensionType extension_type; opaque extension_data<0..2^16-1>`.
fn extension<'a>(reader: &mut Reader<'a>) -> Result<Extension<'a>, TLSError> {
    let extension_type = ExtensionType(reader.u16()?);
    let data = reader.vector(Prefix::U16, 0..=0xFFFF)?;
    Ok(Extension { extension_type, data })
}

/// The extensions of one message, checked as the module's documentation says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Extensions<'a> {
    block: &'a [u8],
    message: MessageKind,
}

impl<'a> Extensions<'a> {
    /// No extensions.
    pub(crate) const fn none(message: MessageKind) -> Self {
        Self { block: &[], message }
    }

    /// The block as a sequence of extensions and no more: what can be said of a hello
    /// that is not a TLS 1.3 one, whose extensions this crate's rules are not about.
    pub(crate) fn decode_syntax(block: &'a [u8], message: MessageKind) -> Result<Self, TLSError> {
        let mut rest = Reader::new(block);
        while !rest.is_empty() {
            extension(&mut rest)?;
        }
        Ok(Self { block, message })
    }

    /// The block, without its length field, of a `message`.
    pub(crate) fn decode(block: &'a [u8], message: MessageKind) -> Result<Self, TLSError> {
        let mut rest = Reader::new(block);
        // One bit for each type below 64, and the types 64 and over as they come.
        let mut seen = 0u64;
        let mut unlisted = [0u16; MAX_UNLISTED_EXTENSIONS];
        let mut unlisted_count = 0;
        while !rest.is_empty() {
            let extension = extension(&mut rest)?;
            let extension_type = extension.extension_type;
            // "If an implementation receives an extension which it recognizes and which
            // is not specified for the message in which it appears, it MUST abort the
            // handshake with an "illegal_parameter" alert."
            if placement(extension_type).is_some_and(|messages| !messages.contains(&message)) {
                return Err(TLSError::IllegalParameter("an extension in a message it is not for"));
            }
            // "There MUST NOT be more than one extension of the same type in a given
            // extension block."
            let repeated = match 1u64.checked_shl(u32::from(extension_type.0)) {
                Some(bit) => {
                    let repeated = seen & bit != 0;
                    seen |= bit;
                    repeated
                }
                None => {
                    let repeated = unlisted[..unlisted_count].contains(&extension_type.0);
                    if !repeated {
                        *unlisted.get_mut(unlisted_count).ok_or(TLSError::LimitExceeded(
                            "over 64 extensions of the types 64 and over",
                        ))? = extension_type.0;
                        unlisted_count += 1;
                    }
                    repeated
                }
            };
            if repeated {
                return Err(TLSError::IllegalParameter("two extensions of one type"));
            }
            // "The "pre_shared_key" extension MUST be the last extension in the
            // ClientHello ... Servers MUST check that it is the last extension and
            // otherwise fail the handshake with an "illegal_parameter" alert."
            if extension_type == ExtensionType::PRE_SHARED_KEY && message == CH && !rest.is_empty()
            {
                return Err(TLSError::IllegalParameter("pre_shared_key is not the last extension"));
            }
            check_contents(extension, message)?;
        }
        // "A client MUST treat receipt of both "max_fragment_length" and
        // "record_size_limit" as a fatal error, and it SHOULD generate an
        // "illegal_parameter" alert" (RFC 8449 Section 5). In a ClientHello the server
        // "MUST ignore" the former instead.
        let both = (1u64 << ExtensionType::MAX_FRAGMENT_LENGTH.0)
            | (1u64 << ExtensionType::RECORD_SIZE_LIMIT.0);
        if message == EE && seen & both == both {
            return Err(TLSError::IllegalParameter(
                "max_fragment_length and record_size_limit together",
            ));
        }
        Ok(Self { block, message })
    }

    /// The message the extensions are in.
    pub const fn message(&self) -> MessageKind {
        self.message
    }

    /// Whether there are none.
    pub const fn is_empty(&self) -> bool {
        self.block.is_empty()
    }

    /// The block as it was sent, without its length field.
    pub(crate) const fn block(&self) -> &'a [u8] {
        self.block
    }

    /// The extensions in the order they were sent, those this crate does not know
    /// included.
    pub fn iter(&self) -> impl Iterator<Item = Extension<'a>> + use<'a> {
        let mut rest = Reader::new(self.block);
        core::iter::from_fn(move || extension(&mut rest).ok())
    }

    /// The types of the extensions in the order they were sent, each once: what a state
    /// machine holds a ServerHello, HelloRetryRequest, EncryptedExtensions or Certificate
    /// to, every type there being one it sent a request for.
    pub fn types(&self) -> impl Iterator<Item = ExtensionType> + use<'a> {
        self.iter().map(|extension| extension.extension_type)
    }

    /// The data of the extension of a type, if it is there.
    pub fn get(&self, extension_type: ExtensionType) -> Option<&'a [u8]> {
        self.iter().find(|extension| extension.extension_type == extension_type).map(|e| e.data)
    }

    /// Whether an extension of a type is there.
    pub fn contains(&self, extension_type: ExtensionType) -> bool {
        self.get(extension_type).is_some()
    }

    /// The data of an extension, if it is there and the message is one of `messages`.
    fn get_in(&self, extension_type: ExtensionType, messages: &[MessageKind]) -> Option<&'a [u8]> {
        if messages.contains(&self.message) { self.get(extension_type) } else { None }
    }

    /// The `host_name` of a ClientHello's `server_name` (RFC 6066 Section 3), as the
    /// client sent it. A server's `server_name` is empty: see [`contains`](Self::contains).
    pub fn host_name(&self) -> Option<&'a [u8]> {
        server_name_list(self.get_in(ExtensionType::SERVER_NAME, &[CH])?).ok().flatten()
    }

    /// The versions of a ClientHello's `supported_versions` (Section 4.3.1).
    pub fn supported_versions(&self) -> Option<CodeList<'a, ProtocolVersion>> {
        versions(self.get_in(ExtensionType::SUPPORTED_VERSIONS, &[CH])?).ok()
    }

    /// The `selected_version` of a ServerHello's or HelloRetryRequest's
    /// `supported_versions`.
    pub fn selected_version(&self) -> Option<ProtocolVersion> {
        let data = self.get_in(ExtensionType::SUPPORTED_VERSIONS, &[SH, HRR])?;
        only_u16(data).ok().map(ProtocolVersion)
    }

    /// The schemes of `signature_algorithms` (Section 4.3.3).
    pub fn signature_algorithms(&self) -> Option<CodeList<'a, SignatureScheme>> {
        signature_schemes(self.get(ExtensionType::SIGNATURE_ALGORITHMS)?).ok()
    }

    /// The schemes of `signature_algorithms_cert`.
    pub fn signature_algorithms_cert(&self) -> Option<CodeList<'a, SignatureScheme>> {
        signature_schemes(self.get(ExtensionType::SIGNATURE_ALGORITHMS_CERT)?).ok()
    }

    /// The groups of `supported_groups` (Section 4.3.7).
    pub fn supported_groups(&self) -> Option<CodeList<'a, NamedGroup>> {
        named_groups(self.get(ExtensionType::SUPPORTED_GROUPS)?).ok()
    }

    /// The shares of a ClientHello's `key_share` (Section 4.3.8).
    pub fn key_shares(&self) -> Option<KeyShares<'a>> {
        KeyShares::decode(self.get_in(ExtensionType::KEY_SHARE, &[CH])?).ok()
    }

    /// The `server_share` of a ServerHello's `key_share`.
    pub fn key_share(&self) -> Option<KeyShareEntry<'a>> {
        server_key_share(self.get_in(ExtensionType::KEY_SHARE, &[SH])?).ok()
    }

    /// The `selected_group` of a HelloRetryRequest's `key_share`.
    pub fn selected_group(&self) -> Option<NamedGroup> {
        only_u16(self.get_in(ExtensionType::KEY_SHARE, &[HRR])?).ok().map(NamedGroup)
    }

    /// The `cookie` (Section 4.3.2).
    pub fn cookie(&self) -> Option<&'a [u8]> {
        cookie(self.get(ExtensionType::COOKIE)?).ok()
    }

    /// The names of `certificate_authorities` (Section 4.3.4).
    pub fn certificate_authorities(&self) -> Option<DistinguishedNames<'a>> {
        DistinguishedNames::decode(self.get(ExtensionType::CERTIFICATE_AUTHORITIES)?).ok()
    }

    /// The protocols a ClientHello's ALPN extension offers (RFC 7301 Section 3.1).
    pub fn alpn_protocols(&self) -> Option<ProtocolNames<'a>> {
        let data = self.get_in(ExtensionType::APPLICATION_LAYER_PROTOCOL_NEGOTIATION, &[CH])?;
        ProtocolNames::decode(data).ok()
    }

    /// The protocol the ALPN extension of EncryptedExtensions selects.
    pub fn alpn_protocol(&self) -> Option<&'a [u8]> {
        let data = self.get_in(ExtensionType::APPLICATION_LAYER_PROTOCOL_NEGOTIATION, &[EE])?;
        selected_protocol(data).ok()
    }

    /// The modes of a ClientHello's `psk_key_exchange_modes` (Section 4.3.9).
    pub fn psk_key_exchange_modes(&self) -> Option<PskKeyExchangeModes<'a>> {
        let data = self.get_in(ExtensionType::PSK_KEY_EXCHANGE_MODES, &[CH])?;
        PskKeyExchangeModes::decode(data).ok()
    }

    /// Whether a ClientHello has `post_handshake_auth` (Section 4.3.6).
    pub fn post_handshake_auth(&self) -> bool {
        self.get_in(ExtensionType::POST_HANDSHAKE_AUTH, &[CH]).is_some()
    }

    /// The pre-shared keys a ClientHello's `pre_shared_key` offers (Section 4.3.11).
    pub fn offered_psks(&self) -> Option<OfferedPsks<'a>> {
        OfferedPsks::decode(self.get_in(ExtensionType::PRE_SHARED_KEY, &[CH])?).ok()
    }

    /// The `selected_identity` of a ServerHello's `pre_shared_key`: "The server's chosen
    /// identity expressed as a (0-based) index into the identities in the client's
    /// "OfferedPsks.identities" list".
    pub fn selected_identity(&self) -> Option<u16> {
        only_u16(self.get_in(ExtensionType::PRE_SHARED_KEY, &[SH])?).ok()
    }

    /// The `max_early_data_size` of a NewSessionTicket's `early_data` (Section 4.7.1).
    pub fn max_early_data_size(&self) -> Option<u32> {
        only_u32(self.get_in(ExtensionType::EARLY_DATA, &[NST])?).ok()
    }

    /// The `record_size_limit` (RFC 8449 Section 4): at least 64. A client may refuse one
    /// over what the protocol allows; a server "MUST NOT enforce this restriction".
    pub fn record_size_limit(&self) -> Option<u16> {
        record_size_limit(self.get(ExtensionType::RECORD_SIZE_LIMIT)?).ok()
    }
}

/// Writes the extensions of a message being encoded, in the order its methods are called.
/// It writes what it is asked to: which extension belongs in which message, and that none
/// is written twice, is the caller's to get right. What it does see to is that nothing
/// follows a ClientHello's `pre_shared_key`, however it was written.
#[derive(Debug)]
pub struct ExtensionsWriter<'w, 'b> {
    out: &'w mut Writer<'b>,
    message: MessageKind,
    /// A ClientHello's `pre_shared_key` has been written.
    closed: bool,
}

impl<'w, 'b> ExtensionsWriter<'w, 'b> {
    pub(crate) const fn new(out: &'w mut Writer<'b>, message: MessageKind) -> Self {
        Self { out, message, closed: false }
    }

    fn extension(
        &mut self,
        extension_type: ExtensionType,
        data: impl FnOnce(&mut Writer<'b>) -> Result<(), TLSError>,
    ) -> Result<(), TLSError> {
        // "The "pre_shared_key" extension MUST be the last extension in the ClientHello"
        // (Section 4.3.11).
        if self.closed {
            return Err(TLSError::InvalidForSending("an extension after pre_shared_key"));
        }
        self.out.u16(extension_type.0)?;
        self.out.vector(Prefix::U16, 0..=0xFFFF, data)?;
        self.closed = extension_type == ExtensionType::PRE_SHARED_KEY && self.message == CH;
        Ok(())
    }

    fn code_list<T: Into<u16>>(
        &mut self,
        extension_type: ExtensionType,
        prefix: Prefix,
        bounds: core::ops::RangeInclusive<usize>,
        items: impl IntoIterator<Item = T>,
    ) -> Result<(), TLSError> {
        self.extension(extension_type, |out| {
            out.vector(prefix, bounds, |out| items.into_iter().try_for_each(|i| out.u16(i.into())))
        })
    }

    /// An extension with `data` as its `extension_data`.
    ///
    /// # Errors
    /// As every method here: [`TLSError::InvalidForSending`] for a value that does not fit
    /// its field, and [`TLSError::OutputTooShort`].
    pub fn raw(&mut self, extension_type: ExtensionType, data: &[u8]) -> Result<(), TLSError> {
        self.extension(extension_type, |out| out.bytes(data))
    }

    /// A ClientHello's `server_name`, with one `host_name` (RFC 6066 Section 3).
    ///
    /// # Errors
    /// See [`raw`](Self::raw).
    pub fn server_name(&mut self, host_name: &[u8]) -> Result<(), TLSError> {
        self.extension(ExtensionType::SERVER_NAME, |out| {
            out.vector(Prefix::U16, 1..=0xFFFF, |out| {
                // `host_name(0)`.
                out.u8(0)?;
                out.vector(Prefix::U16, 1..=0xFFFF, |out| out.bytes(host_name))
            })
        })
    }

    /// A ClientHello's `supported_versions` (Section 4.3.1).
    ///
    /// # Errors
    /// See [`raw`](Self::raw).
    pub fn supported_versions(
        &mut self,
        versions: impl IntoIterator<Item = ProtocolVersion>,
    ) -> Result<(), TLSError> {
        self.code_list(ExtensionType::SUPPORTED_VERSIONS, Prefix::U8, 2..=254, versions)
    }

    /// A ServerHello's or HelloRetryRequest's `supported_versions`.
    ///
    /// # Errors
    /// See [`raw`](Self::raw).
    pub fn selected_version(&mut self, version: ProtocolVersion) -> Result<(), TLSError> {
        self.extension(ExtensionType::SUPPORTED_VERSIONS, |out| out.u16(version.0))
    }

    /// `signature_algorithms` (Section 4.3.3).
    ///
    /// # Errors
    /// See [`raw`](Self::raw).
    pub fn signature_algorithms(
        &mut self,
        schemes: impl IntoIterator<Item = SignatureScheme>,
    ) -> Result<(), TLSError> {
        self.code_list(ExtensionType::SIGNATURE_ALGORITHMS, Prefix::U16, 2..=0xFFFE, schemes)
    }

    /// `signature_algorithms_cert`.
    ///
    /// # Errors
    /// See [`raw`](Self::raw).
    pub fn signature_algorithms_cert(
        &mut self,
        schemes: impl IntoIterator<Item = SignatureScheme>,
    ) -> Result<(), TLSError> {
        self.code_list(ExtensionType::SIGNATURE_ALGORITHMS_CERT, Prefix::U16, 2..=0xFFFE, schemes)
    }

    /// `supported_groups` (Section 4.3.7).
    ///
    /// # Errors
    /// See [`raw`](Self::raw).
    pub fn supported_groups(
        &mut self,
        groups: impl IntoIterator<Item = NamedGroup>,
    ) -> Result<(), TLSError> {
        self.code_list(ExtensionType::SUPPORTED_GROUPS, Prefix::U16, 2..=0xFFFF, groups)
    }

    /// A ClientHello's `key_share` (Section 4.3.8); no shares asks the server to choose a
    /// group.
    ///
    /// # Errors
    /// See [`raw`](Self::raw).
    pub fn key_shares<'s>(
        &mut self,
        shares: impl IntoIterator<Item = KeyShareEntry<'s>>,
    ) -> Result<(), TLSError> {
        self.extension(ExtensionType::KEY_SHARE, |out| {
            out.vector(Prefix::U16, 0..=0xFFFF, |out| {
                shares.into_iter().try_for_each(|share| write_key_share_entry(out, share))
            })
        })
    }

    /// A ClientHello's `key_share` of shares that are made where they go: each is its
    /// group, the most octets its `key_exchange` takes, and what writes it at the front of
    /// that many and returns its length.
    ///
    /// # Errors
    /// See [`raw`](Self::raw), and what a share's writing returns.
    pub fn key_shares_with<W>(
        &mut self,
        shares: impl IntoIterator<Item = (NamedGroup, usize, W)>,
    ) -> Result<(), TLSError>
    where
        W: FnOnce(&mut [u8]) -> Result<usize, TLSError>,
    {
        self.extension(ExtensionType::KEY_SHARE, |out| {
            out.vector(Prefix::U16, 0..=0xFFFF, |out| {
                shares.into_iter().try_for_each(|(group, max_len, write)| {
                    write_key_share_entry_with(out, group, max_len, write)
                })
            })
        })
    }

    /// A ServerHello's `key_share`.
    ///
    /// # Errors
    /// See [`raw`](Self::raw).
    pub fn key_share(&mut self, share: KeyShareEntry<'_>) -> Result<(), TLSError> {
        self.extension(ExtensionType::KEY_SHARE, |out| write_key_share_entry(out, share))
    }

    /// A ServerHello's `key_share` of a share that is made where it goes, as
    /// [`key_shares_with`](Self::key_shares_with) takes one.
    ///
    /// # Errors
    /// See [`raw`](Self::raw), and what the share's writing returns.
    pub fn key_share_with(
        &mut self,
        group: NamedGroup,
        max_len: usize,
        write: impl FnOnce(&mut [u8]) -> Result<usize, TLSError>,
    ) -> Result<(), TLSError> {
        self.extension(ExtensionType::KEY_SHARE, |out| {
            write_key_share_entry_with(out, group, max_len, write)
        })
    }

    /// A HelloRetryRequest's `key_share`.
    ///
    /// # Errors
    /// See [`raw`](Self::raw).
    pub fn selected_group(&mut self, group: NamedGroup) -> Result<(), TLSError> {
        self.extension(ExtensionType::KEY_SHARE, |out| out.u16(group.0))
    }

    /// `cookie` (Section 4.3.2).
    ///
    /// # Errors
    /// See [`raw`](Self::raw).
    pub fn cookie(&mut self, cookie: &[u8]) -> Result<(), TLSError> {
        self.extension(ExtensionType::COOKIE, |out| {
            out.vector(Prefix::U16, 1..=0xFFFF, |out| out.bytes(cookie))
        })
    }

    /// `certificate_authorities` (Section 4.3.4), of the encodings of distinguished names.
    ///
    /// # Errors
    /// See [`raw`](Self::raw).
    pub fn certificate_authorities<'s>(
        &mut self,
        names: impl IntoIterator<Item = &'s [u8]>,
    ) -> Result<(), TLSError> {
        self.extension(ExtensionType::CERTIFICATE_AUTHORITIES, |out| {
            out.vector(Prefix::U16, 3..=0xFFFF, |out| {
                names
                    .into_iter()
                    .try_for_each(|name| out.vector(Prefix::U16, 1..=0xFFFF, |out| out.bytes(name)))
            })
        })
    }

    /// The ALPN extension (RFC 7301 Section 3.1): a client's offers, or the one name a
    /// server selects.
    ///
    /// # Errors
    /// See [`raw`](Self::raw).
    pub fn alpn_protocols<'s>(
        &mut self,
        names: impl IntoIterator<Item = &'s [u8]>,
    ) -> Result<(), TLSError> {
        self.extension(ExtensionType::APPLICATION_LAYER_PROTOCOL_NEGOTIATION, |out| {
            out.vector(Prefix::U16, 2..=0xFFFF, |out| {
                names
                    .into_iter()
                    .try_for_each(|name| out.vector(Prefix::U8, 1..=0xFF, |out| out.bytes(name)))
            })
        })
    }

    /// A ClientHello's `post_handshake_auth` (Section 4.3.6), whose data "is zero length".
    ///
    /// # Errors
    /// See [`raw`](Self::raw).
    pub fn post_handshake_auth(&mut self) -> Result<(), TLSError> {
        self.raw(ExtensionType::POST_HANDSHAKE_AUTH, &[])
    }

    /// A ClientHello's `psk_key_exchange_modes` (Section 4.3.9).
    ///
    /// # Errors
    /// See [`raw`](Self::raw).
    pub fn psk_key_exchange_modes(
        &mut self,
        modes: impl IntoIterator<Item = PskKeyExchangeMode>,
    ) -> Result<(), TLSError> {
        self.extension(ExtensionType::PSK_KEY_EXCHANGE_MODES, |out| {
            out.vector(Prefix::U8, 1..=255, |out| {
                modes.into_iter().try_for_each(|mode| out.u8(mode.0))
            })
        })
    }

    /// A ClientHello's `pre_shared_key` (Section 4.3.11), which is its last extension:
    /// every method fails after this one. A binder is over the ClientHello it is in, up
    /// to the identities, with the lengths "set as if binders of the correct lengths were
    /// present", so each of `binders` is written as it is given, of its final length, and
    /// the binders are put in their place once the message is whole: they are its last
    /// octets.
    ///
    /// # Errors
    /// See [`raw`](Self::raw); and [`TLSError::InvalidForSending`] if the binders are not
    /// one for each identity.
    pub fn pre_shared_key<'s>(
        &mut self,
        identities: impl IntoIterator<Item = PskIdentity<'s>>,
        binders: impl IntoIterator<Item = &'s [u8]>,
    ) -> Result<(), TLSError> {
        let (mut identity_count, mut binder_count) = (0usize, 0usize);
        self.extension(ExtensionType::PRE_SHARED_KEY, |out| {
            out.vector(Prefix::U16, 7..=0xFFFF, |out| {
                identities.into_iter().try_for_each(|identity| {
                    identity_count += 1;
                    out.vector(Prefix::U16, 1..=0xFFFF, |out| out.bytes(identity.identity))?;
                    out.u32(identity.obfuscated_ticket_age)
                })
            })?;
            out.vector(Prefix::U16, 33..=0xFFFF, |out| {
                binders.into_iter().try_for_each(|binder| {
                    binder_count += 1;
                    out.vector(Prefix::U8, 32..=255, |out| out.bytes(binder))
                })
            })
        })?;
        if identity_count != binder_count {
            return Err(TLSError::InvalidForSending("the binders are not one for each identity"));
        }
        Ok(())
    }

    /// A ServerHello's `pre_shared_key`: the `selected_identity`.
    ///
    /// # Errors
    /// See [`raw`](Self::raw).
    pub fn selected_identity(&mut self, selected_identity: u16) -> Result<(), TLSError> {
        self.extension(ExtensionType::PRE_SHARED_KEY, |out| out.u16(selected_identity))
    }

    /// `record_size_limit` (RFC 8449 Section 4).
    ///
    /// # Errors
    /// See [`raw`](Self::raw); a limit under 64 is not valid for sending.
    pub fn record_size_limit(&mut self, limit: u16) -> Result<(), TLSError> {
        if limit < 64 {
            return Err(TLSError::InvalidForSending("a record size limit under 64"));
        }
        self.extension(ExtensionType::RECORD_SIZE_LIMIT, |out| out.u16(limit))
    }
}

fn write_key_share_entry(out: &mut Writer<'_>, share: KeyShareEntry<'_>) -> Result<(), TLSError> {
    out.u16(share.group.0)?;
    out.vector(Prefix::U16, 1..=0xFFFF, |out| out.bytes(share.key_exchange))
}

fn write_key_share_entry_with(
    out: &mut Writer<'_>,
    group: NamedGroup,
    max_len: usize,
    write: impl FnOnce(&mut [u8]) -> Result<usize, TLSError>,
) -> Result<(), TLSError> {
    out.u16(group.0)?;
    out.vector(Prefix::U16, 1..=0xFFFF, |out| out.bytes_with(max_len, write))
}
