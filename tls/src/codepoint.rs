//! The registries a handshake names its choices from, each as the integer on the wire with
//! the values this crate knows as associated constants. A value that is none of them is
//! still a value of the type: a peer may offer what this crate has never heard of, and
//! "MUST ignore" (RFC 9846 Sections 4.2.2, 4.3.1 and 4.3.7's lists) needs it carried, not
//! refused.

use core::marker::PhantomData;

use crate::TLSError;

/// `ProtocolVersion` (RFC 9846 Section 4.2.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProtocolVersion(pub u16);

impl ProtocolVersion {
    /// TLS 1.2, 0x0303: what the `legacy_version` fields hold (Section 4.2.2).
    pub const TLS_1_2: Self = Self(0x0303);
    /// TLS 1.3, 0x0304 (Section 4.3.1).
    pub const TLS_1_3: Self = Self(0x0304);
}

/// `CipherSuite` (RFC 9846 Appendix B.4).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct CipherSuite(pub u16);

impl CipherSuite {
    /// `TLS_AES_128_GCM_SHA256`, {0x13,0x01}.
    pub const TLS_AES_128_GCM_SHA256: Self = Self(0x1301);
    /// `TLS_AES_256_GCM_SHA384`, {0x13,0x02}.
    pub const TLS_AES_256_GCM_SHA384: Self = Self(0x1302);
    /// `TLS_CHACHA20_POLY1305_SHA256`, {0x13,0x03}.
    pub const TLS_CHACHA20_POLY1305_SHA256: Self = Self(0x1303);
    /// `TLS_SM4_GCM_SM3`, {0x00,0xC6} (RFC 8998 Section 2).
    pub const TLS_SM4_GCM_SM3: Self = Self(0x00C6);
    /// `TLS_SM4_CCM_SM3`, {0x00,0xC7} (RFC 8998 Section 2).
    pub const TLS_SM4_CCM_SM3: Self = Self(0x00C7);

    /// The suite's name in RFC 9846 Appendix B.4 or RFC 8998 Section 2, if this crate knows the
    /// value.
    pub const fn name(self) -> Option<&'static str> {
        Some(match self {
            Self::TLS_AES_128_GCM_SHA256 => "TLS_AES_128_GCM_SHA256",
            Self::TLS_AES_256_GCM_SHA384 => "TLS_AES_256_GCM_SHA384",
            Self::TLS_CHACHA20_POLY1305_SHA256 => "TLS_CHACHA20_POLY1305_SHA256",
            Self::TLS_SM4_GCM_SM3 => "TLS_SM4_GCM_SM3",
            Self::TLS_SM4_CCM_SM3 => "TLS_SM4_CCM_SM3",
            _ => return None,
        })
    }
}

/// The [name](CipherSuite::name), or the value in hexadecimal if it has none here.
impl core::fmt::Debug for CipherSuite {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => f.write_str(name),
            None => write!(f, "CipherSuite({:#06x})", self.0),
        }
    }
}

/// `NamedGroup` (RFC 9846 Section 4.3.7).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct NamedGroup(pub u16);

impl NamedGroup {
    /// `secp256r1(0x0017)`.
    pub const SECP256R1: Self = Self(0x0017);
    /// `secp384r1(0x0018)`.
    pub const SECP384R1: Self = Self(0x0018);
    /// `curveSM2`, 41 (RFC 8998 Section 2).
    pub const CURVE_SM2: Self = Self(41);
    /// `x25519(0x001D)`.
    pub const X25519: Self = Self(0x001D);
    /// X25519MLKEM768, 4588 (0x11EC) (RFC 10024 Section 7.1).
    pub const X25519MLKEM768: Self = Self(0x11EC);
    /// `mlkem512(0x0200)` (draft-ietf-tls-mlkem-11 Section 4.1).
    pub const MLKEM512: Self = Self(0x0200);
    /// `mlkem768(0x0201)` (draft-ietf-tls-mlkem-11 Section 4.1).
    pub const MLKEM768: Self = Self(0x0201);
    /// `mlkem1024(0x0202)` (draft-ietf-tls-mlkem-11 Section 4.1).
    pub const MLKEM1024: Self = Self(0x0202);

    /// The group's name in the specification it is cited to above, if this crate knows the
    /// value.
    pub const fn name(self) -> Option<&'static str> {
        Some(match self {
            Self::SECP256R1 => "secp256r1",
            Self::SECP384R1 => "secp384r1",
            Self::CURVE_SM2 => "curveSM2",
            Self::X25519 => "x25519",
            Self::X25519MLKEM768 => "X25519MLKEM768",
            Self::MLKEM512 => "mlkem512",
            Self::MLKEM768 => "mlkem768",
            Self::MLKEM1024 => "mlkem1024",
            _ => return None,
        })
    }
}

/// The [name](NamedGroup::name), or the value in hexadecimal if it has none here.
impl core::fmt::Debug for NamedGroup {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => f.write_str(name),
            None => write!(f, "NamedGroup({:#06x})", self.0),
        }
    }
}

/// `SignatureScheme` (RFC 9846 Section 4.3.3).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SignatureScheme(pub u16);

impl SignatureScheme {
    /// `rsa_pkcs1_sha256(0x0401)`.
    pub const RSA_PKCS1_SHA256: Self = Self(0x0401);
    /// `rsa_pkcs1_sha384(0x0501)`.
    pub const RSA_PKCS1_SHA384: Self = Self(0x0501);
    /// `rsa_pkcs1_sha512(0x0601)`.
    pub const RSA_PKCS1_SHA512: Self = Self(0x0601);
    /// `ecdsa_secp256r1_sha256(0x0403)`.
    pub const ECDSA_SECP256R1_SHA256: Self = Self(0x0403);
    /// `ecdsa_secp384r1_sha384(0x0503)`.
    pub const ECDSA_SECP384R1_SHA384: Self = Self(0x0503);
    /// `rsa_pss_rsae_sha256(0x0804)`.
    pub const RSA_PSS_RSAE_SHA256: Self = Self(0x0804);
    /// `rsa_pss_rsae_sha384(0x0805)`.
    pub const RSA_PSS_RSAE_SHA384: Self = Self(0x0805);
    /// `rsa_pss_rsae_sha512(0x0806)`.
    pub const RSA_PSS_RSAE_SHA512: Self = Self(0x0806);
    /// `ed25519(0x0807)`.
    pub const ED25519: Self = Self(0x0807);
    /// `ecdsa_secp521r1_sha512(0x0603)`.
    pub const ECDSA_SECP521R1_SHA512: Self = Self(0x0603);
    /// `ed448(0x0808)`.
    pub const ED448: Self = Self(0x0808);
    /// `sm2sig_sm3`, 0x0708 (RFC 8998 Section 2).
    pub const SM2SIG_SM3: Self = Self(0x0708);
    /// `rsa_pss_pss_sha256(0x0809)`.
    pub const RSA_PSS_PSS_SHA256: Self = Self(0x0809);
    /// `rsa_pss_pss_sha384(0x080a)`.
    pub const RSA_PSS_PSS_SHA384: Self = Self(0x080a);
    /// `rsa_pss_pss_sha512(0x080b)`.
    pub const RSA_PSS_PSS_SHA512: Self = Self(0x080b);
    /// `rsa_pkcs1_sha1(0x0201)`, a legacy algorithm.
    pub const RSA_PKCS1_SHA1: Self = Self(0x0201);
    /// `ecdsa_sha1(0x0203)`, a legacy algorithm.
    pub const ECDSA_SHA1: Self = Self(0x0203);
    /// `mldsa44(0x0904)`: ML-DSA-44 (draft-ietf-tls-mldsa-06 Section 3).
    pub const MLDSA44: Self = Self(0x0904);
    /// `mldsa65(0x0905)`: ML-DSA-65.
    pub const MLDSA65: Self = Self(0x0905);
    /// `mldsa87(0x0906)`: ML-DSA-87.
    pub const MLDSA87: Self = Self(0x0906);

    /// The scheme's name in the specification it is cited to above, if this crate knows the
    /// value.
    pub const fn name(self) -> Option<&'static str> {
        Some(match self {
            Self::RSA_PKCS1_SHA256 => "rsa_pkcs1_sha256",
            Self::RSA_PKCS1_SHA384 => "rsa_pkcs1_sha384",
            Self::RSA_PKCS1_SHA512 => "rsa_pkcs1_sha512",
            Self::ECDSA_SECP256R1_SHA256 => "ecdsa_secp256r1_sha256",
            Self::ECDSA_SECP384R1_SHA384 => "ecdsa_secp384r1_sha384",
            Self::RSA_PSS_RSAE_SHA256 => "rsa_pss_rsae_sha256",
            Self::RSA_PSS_RSAE_SHA384 => "rsa_pss_rsae_sha384",
            Self::RSA_PSS_RSAE_SHA512 => "rsa_pss_rsae_sha512",
            Self::ED25519 => "ed25519",
            Self::ECDSA_SECP521R1_SHA512 => "ecdsa_secp521r1_sha512",
            Self::ED448 => "ed448",
            Self::SM2SIG_SM3 => "sm2sig_sm3",
            Self::RSA_PSS_PSS_SHA256 => "rsa_pss_pss_sha256",
            Self::RSA_PSS_PSS_SHA384 => "rsa_pss_pss_sha384",
            Self::RSA_PSS_PSS_SHA512 => "rsa_pss_pss_sha512",
            Self::RSA_PKCS1_SHA1 => "rsa_pkcs1_sha1",
            Self::ECDSA_SHA1 => "ecdsa_sha1",
            Self::MLDSA44 => "mldsa44",
            Self::MLDSA65 => "mldsa65",
            Self::MLDSA87 => "mldsa87",
            _ => return None,
        })
    }
}

/// The [name](SignatureScheme::name), or the value in hexadecimal if it has none here.
impl core::fmt::Debug for SignatureScheme {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => f.write_str(name),
            None => write!(f, "SignatureScheme({:#06x})", self.0),
        }
    }
}

/// `ExtensionType` (RFC 9846 Section 4.3): the types of that section's table, and
/// `record_size_limit`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ExtensionType(pub u16);

impl ExtensionType {
    /// `server_name(0)` (RFC 6066 Section 3).
    pub const SERVER_NAME: Self = Self(0);
    /// `max_fragment_length(1)`.
    pub const MAX_FRAGMENT_LENGTH: Self = Self(1);
    /// `status_request(5)`.
    pub const STATUS_REQUEST: Self = Self(5);
    /// `supported_groups(10)`.
    pub const SUPPORTED_GROUPS: Self = Self(10);
    /// `signature_algorithms(13)`.
    pub const SIGNATURE_ALGORITHMS: Self = Self(13);
    /// `use_srtp(14)`.
    pub const USE_SRTP: Self = Self(14);
    /// `heartbeat(15)`.
    pub const HEARTBEAT: Self = Self(15);
    /// `application_layer_protocol_negotiation(16)` (RFC 7301 Section 3.1).
    pub const APPLICATION_LAYER_PROTOCOL_NEGOTIATION: Self = Self(16);
    /// `signed_certificate_timestamp(18)`.
    pub const SIGNED_CERTIFICATE_TIMESTAMP: Self = Self(18);
    /// `client_certificate_type(19)`.
    pub const CLIENT_CERTIFICATE_TYPE: Self = Self(19);
    /// `server_certificate_type(20)`.
    pub const SERVER_CERTIFICATE_TYPE: Self = Self(20);
    /// `padding(21)`.
    pub const PADDING: Self = Self(21);
    /// `record_size_limit`, 28 (RFC 8449 Section 7).
    pub const RECORD_SIZE_LIMIT: Self = Self(28);
    /// `pre_shared_key(41)`.
    pub const PRE_SHARED_KEY: Self = Self(41);
    /// `early_data(42)`.
    pub const EARLY_DATA: Self = Self(42);
    /// `supported_versions(43)`.
    pub const SUPPORTED_VERSIONS: Self = Self(43);
    /// `cookie(44)`.
    pub const COOKIE: Self = Self(44);
    /// `psk_key_exchange_modes(45)`.
    pub const PSK_KEY_EXCHANGE_MODES: Self = Self(45);
    /// `certificate_authorities(47)`.
    pub const CERTIFICATE_AUTHORITIES: Self = Self(47);
    /// `oid_filters(48)`.
    pub const OID_FILTERS: Self = Self(48);
    /// `post_handshake_auth(49)`.
    pub const POST_HANDSHAKE_AUTH: Self = Self(49);
    /// `signature_algorithms_cert(50)`.
    pub const SIGNATURE_ALGORITHMS_CERT: Self = Self(50);
    /// `key_share(51)`.
    pub const KEY_SHARE: Self = Self(51);
}

/// `HandshakeType` (RFC 9846 Section 4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HandshakeType(pub u8);

impl HandshakeType {
    /// `client_hello(1)`.
    pub const CLIENT_HELLO: Self = Self(1);
    /// `server_hello(2)`.
    pub const SERVER_HELLO: Self = Self(2);
    /// `new_session_ticket(4)`.
    pub const NEW_SESSION_TICKET: Self = Self(4);
    /// `end_of_early_data(5)`.
    pub const END_OF_EARLY_DATA: Self = Self(5);
    /// `encrypted_extensions(8)`.
    pub const ENCRYPTED_EXTENSIONS: Self = Self(8);
    /// `certificate(11)`.
    pub const CERTIFICATE: Self = Self(11);
    /// `certificate_request(13)`.
    pub const CERTIFICATE_REQUEST: Self = Self(13);
    /// `certificate_verify(15)`.
    pub const CERTIFICATE_VERIFY: Self = Self(15);
    /// `finished(20)`.
    pub const FINISHED: Self = Self(20);
    /// `key_update(24)`.
    pub const KEY_UPDATE: Self = Self(24);
    /// `message_hash(254)`: the transcript's stand-in for a first ClientHello (Section
    /// 4.1), never a message on the wire.
    pub const MESSAGE_HASH: Self = Self(254);
}

impl From<u16> for ProtocolVersion {
    fn from(value: u16) -> Self {
        Self(value)
    }
}

impl From<ProtocolVersion> for u16 {
    fn from(value: ProtocolVersion) -> Self {
        value.0
    }
}

impl From<u16> for CipherSuite {
    fn from(value: u16) -> Self {
        Self(value)
    }
}

impl From<CipherSuite> for u16 {
    fn from(value: CipherSuite) -> Self {
        value.0
    }
}

impl From<u16> for NamedGroup {
    fn from(value: u16) -> Self {
        Self(value)
    }
}

impl From<NamedGroup> for u16 {
    fn from(value: NamedGroup) -> Self {
        value.0
    }
}

impl From<u16> for SignatureScheme {
    fn from(value: u16) -> Self {
        Self(value)
    }
}

impl From<SignatureScheme> for u16 {
    fn from(value: SignatureScheme) -> Self {
        value.0
    }
}

/// A list of two-octet code points as it was received, in the sender's order of
/// preference. Its length was checked when the message was read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CodeList<'a, T> {
    octets: &'a [u8],
    kind: PhantomData<T>,
}

impl<'a, T: From<u16> + PartialEq> CodeList<'a, T> {
    /// The list whose encoding, without its length field, is `octets`.
    ///
    /// # Errors
    /// [`TLSError::Decode`] if `octets` is not a whole number of code points.
    pub(crate) fn new(octets: &'a [u8]) -> Result<Self, TLSError> {
        if !octets.as_chunks::<2>().1.is_empty() {
            return Err(TLSError::Decode("a list of code points has an odd length"));
        }
        Ok(Self { octets, kind: PhantomData })
    }

    /// The code points, first preference first.
    pub fn iter(&self) -> impl Iterator<Item = T> + use<'a, T> {
        self.octets.as_chunks::<2>().0.iter().map(|pair| T::from(u16::from_be_bytes(*pair)))
    }

    /// Whether `value` is in the list.
    pub fn contains(&self, value: T) -> bool {
        self.iter().any(|item| item == value)
    }

    /// How many code points there are.
    pub const fn len(&self) -> usize {
        self.octets.len() / 2
    }

    /// Whether the list is empty.
    pub const fn is_empty(&self) -> bool {
        self.octets.is_empty()
    }
}
