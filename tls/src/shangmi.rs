//! The ShangMi profile of TLS 1.3 (RFC 8998): the cipher suites `TLS_SM4_GCM_SM3` and
//! `TLS_SM4_CCM_SM3`, the group `curveSM2` and the signature scheme `sm2sig_sm3`, for
//! where the SM algorithms are required. "The use of these algorithms with TLS 1.3 is not
//! endorsed by the IETF" (the RFC's abstract), and each of the four is Recommended "No" in
//! its registry (Section 4): the suites and the group are in no configuration that does
//! not ask for the profile, and the scheme is the last of every other configuration's.
//!
//! A configuration is of the profile or it is not.
//! [`ClientConfig::shangmi`](crate::client::ClientConfig::shangmi) and
//! [`ServerConfig::shangmi`](crate::server::ServerConfig::shangmi) make one that has the
//! four and nothing else, so what Section 3.3.1.1 requires of a ClientHello holds of every
//! one it sends: "For the supported_groups extension, "curveSM2" MUST be included", "For
//! the signature_algorithms extension, "sm2sig_sm3" MUST be included" and "For the
//! key_share extension, a KeyShareEntry for the "curveSM2" group MUST be included". Any
//! other configuration has neither suite and not the group, and refuses them where it is
//! given suites or groups. A server for both kinds of client is two configurations.
//!
//! `sm2sig_sm3` is a signature scheme of any configuration, the profile's one and the last
//! of [`DEFAULT_SIGNATURE_SCHEMES`](crate::verify::DEFAULT_SIGNATURE_SCHEMES): an SM2 key
//! authenticates either end under a suite of RFC 9846 as another key does, its
//! CertificateVerify under [`SM2_SIGNER_ID`], which Section 3.2.1 has for "the
//! authentication method for a TLS 1.3 handshake" and not for its suites alone. Section
//! 3.3.3's rules of a certificate do not say which handshakes they are of: they are
//! applied as the profile's, the RFC being one that "specifies a profile of TLS 1.3", and
//! to no certificate outside it, where an SM2 key's certificate may be signed as its
//! issuer signs. A configuration is without the scheme by
//! [`ClientConfig::with_signature_schemes`](crate::client::ClientConfig::with_signature_schemes),
//! for what a client offers and takes a CertificateVerify under, or
//! [`ServerConfig::with_signature_schemes`](crate::server::ServerConfig::with_signature_schemes),
//! for what a server signs under, and a path without SM2 by the `curves` or `signatures`
//! of its verifier's [`VerifierPolicy`](bouncycastle_pkix::operator::VerifierPolicy). The
//! schemes of a server's CertificateRequest are its verifier's, and
//! [`PKIXClientVerifier`](crate::verify::PKIXClientVerifier)'s are fixed: the policy is
//! what refuses a client's SM2 key.
//!
//! A server that can select nothing ends the handshake with `handshake_failure`, whichever
//! kind it is. For one that is not of the profile and a ClientHello of the profile alone
//! that is not RFC 8998's alert: "If a server is not configured to use the cipher suites
//! defined in this document, it SHOULD choose another cipher suite in the list that the
//! TLS 1.3 client provides; otherwise, the server MUST abort the handshake with an
//! "illegal_parameter" alert" (Section 3.3.1.2). It is RFC 9846's, whose Section 4.2.1
//! has a server "unable to negotiate a supported set of parameters" send
//! `handshake_failure` or `insufficient_security`, and whose `illegal_parameter` is for a
//! field that "was incorrect or inconsistent with other fields" (Section 6.2).
//!
//! A peer authenticates with an SM2 key in a certificate signed with SM2
//! ([`check_certificate`]), and signs its CertificateVerify under the identifier
//! [`SM2_SIGNER_ID`], which is not the one certificates are signed under: a credential's
//! key is given through [`private_key_handle`]. A CertificateRequest lists the one scheme:
//! "The only valid signature algorithm present in "signature_algorithms" extension MUST be
//! "sm2sig_sm3"" (Section 3.3.2), which is also how "the signature algorithm for the
//! client's certificate MUST use the SM2/SM3 procedure specified by this document" is
//! read, as Section 3.3.3's rules of the client's certificate. A client of the profile
//! that is asked under other schemes beside it answers under it.
//!
//! The profile is of the handshake's algorithms and the record protection, and not of
//! everything a server does: a ticket is protected as the configured
//! [`TicketProtector`](crate::resumption::TicketProtector) does it, the one provided under
//! AES-256-GCM, and SHA-256 digests the server name a ticket is for and what a second
//! ClientHello is to repeat of a first. `signature_algorithms_cert` is not sent and not
//! acted on.
//!
//! ```no_run
//! # use bouncycastle_ec::sm2::SM2PrivateKey;
//! # use bouncycastle_pkix::certpath::TrustAnchor;
//! # use bouncycastle_pkix::operator::Credential;
//! # use bouncycastle_tls::client::ClientConfig;
//! # use bouncycastle_tls::server::ServerConfig;
//! # use bouncycastle_tls::clock::Clock;
//! # use bouncycastle_tls::verify::{PKIXServerVerifier, check_credential_key};
//! # use bouncycastle_tls::{TLSError, shangmi};
//! # fn run(
//! #     key: &SM2PrivateKey,
//! #     chain: &[u8],
//! #     anchors: &[TrustAnchor<'_>],
//! #     clock: &dyn Clock,
//! #     rng: &mut dyn bouncycastle_core::traits::RNG,
//! # ) -> Result<(), TLSError> {
//! // A server: the key signs under the identifier of a CertificateVerify.
//! let handle = shangmi::private_key_handle(key);
//! let credentials = [Credential::new(&handle, chain)];
//! check_credential_key(&credentials[0], rng)?;
//! let server = ServerConfig::shangmi(&credentials)?;
//!
//! // A client: paths to `anchors`, their certificates signed under the default identifier.
//! let verifier = PKIXServerVerifier::new(anchors, clock);
//! let client = ClientConfig::shangmi("example.com", &verifier)?;
//! # let _ = (server, client);
//! # Ok(())
//! # }
//! ```
//!
//! # 🚨 Security Considerations 🚨
//! - The profile is what RFC 8998 specifies and no more: "At the time of writing, there are
//!   no known weak keys for SM cryptographic algorithms SM2, SM3 and SM4, and no security
//!   issues have been found for these algorithms" is the whole of its own analysis
//!   (Section 5). A connection under it reports 128 bits, curveSM2's and SM4's.
//! - **Two identifiers.** A CertificateVerify is signed and verified under
//!   [`SM2_SIGNER_ID`]; a certificate under the identifier its issuer chose, which is
//!   [`DEFAULT_SIGNER_ID`](bouncycastle_pkix::operator::sm2::DEFAULT_SIGNER_ID) unless a
//!   verifier's policy names another
//!   ([`VerifierPolicy::sm2_signer_id`](bouncycastle_pkix::operator::VerifierPolicy::sm2_signer_id)).
//!   OpenSSL 3.0's commands sign certificates under the empty identifier unless told one,
//!   as `pkix`'s tests have one that was.
//! - **A credential's handle is not checked by a configuration**, which cannot see the
//!   identifier it signs under. A key read as an
//!   [`AnyPrivateKey`](bouncycastle_pkix::operator::AnyPrivateKey), or any handle not made
//!   by [`private_key_handle`] or told [`SM2_SIGNER_ID`], signs under the certificates'
//!   identifier, and the peer ends the handshake with `decrypt_error`.
//!   [`check_credential_key`](crate::verify::check_credential_key) finds it first. A key
//!   in a device needs a handle of the device's that signs under [`SM2_SIGNER_ID`].
//! - **A key under two identifiers** signs for TLS and for whatever else holds the same
//!   key under the other; the identifier is all that keeps a signature of one from being
//!   one of the other.
//! - The record limits before a key update are not the RFC's, which has none: SM4-GCM's
//!   is AES-GCM's 2^24 records, and SM4-CCM's two under the 2^23 RFC 9147 Section 4.5.3
//!   gives for AES-CCM, the KeyUpdate and an alert being within it.
//! - The DER `SEQUENCE { r, s }` of a CertificateVerify's signature and the uncompressed
//!   point of a key share are what Bouncy Castle Java's TLS sends; the RFC states
//!   neither.

use crate::TLSError;
use crate::codepoint::{CipherSuite, SignatureScheme};
use crate::group::{DEFAULT_KEY_SHARES, DEFAULT_SUPPORTED_GROUPS, SupportedGroup};
use crate::suite::{SHANGMI_SUITES, SUPPORTED_SUITES};
use bouncycastle_ec::sm2::{SM2PrivateKey, SM2SignerId};
use bouncycastle_pkix::operator::Credential;
use bouncycastle_pkix::operator::sm2::{MAX_SIGNER_ID_LEN, SM2PrivateKeyHandle};
use bouncycastle_pkix::x509::{AlgorithmParameters, Certificate, SubjectPublicKeyInfo, oid};

/// The identifier an `sm2sig_sm3` CertificateVerify is signed and verified under: "In all
/// uses except when a client of a server needs to verify a peer's SM2 certificate in the
/// Certificate message, an implementation of this document MUST use the following ASCII
/// string value as the SM2 identifier when doing a TLS 1.3 key exchange:
/// TLSv1.3+GM+Cipher+Suite" (RFC 8998 Section 3.2.1).
pub const SM2_SIGNER_ID: SM2SignerId<'static> = SM2SignerId(b"TLSv1.3+GM+Cipher+Suite");

/// The cipher suites of the profile, in the order a configuration of it has them.
pub const CIPHER_SUITES: [CipherSuite; 2] = SHANGMI_SUITES;

/// The one group of the profile, which is also the one a key share is sent for.
pub const GROUPS: [SupportedGroup; 1] = [SupportedGroup::CurveSM2];

/// The one signature scheme of the profile.
pub const SIGNATURE_SCHEMES: [SignatureScheme; 1] = [SignatureScheme::SM2SIG_SM3];

/// A handle on `key` that signs under [`SM2_SIGNER_ID`], for the credential of a
/// configuration, of the profile or not. A handle made any other way signs under another
/// identifier unless it is told this one, and a peer refuses its CertificateVerify.
pub const fn private_key_handle(key: &SM2PrivateKey) -> SM2PrivateKeyHandle<'_> {
    match SM2PrivateKeyHandle::new(key).with_signer_id(SM2_SIGNER_ID) {
        Ok(handle) => handle,
        // The one refusal is of an identifier longer than the assertion below allows.
        Err(_) => unreachable!(),
    }
}

const _: () = assert!(SM2_SIGNER_ID.0.len() <= MAX_SIGNER_ID_LEN);

/// Checks what RFC 8998 Section 3.3.3 requires of the certificate a peer authenticates
/// with, `end_entity` in DER, which is that one certificate and not its path: "The public key in the certificate MUST be a valid SM2
/// public key" and "The signature algorithm used by the CA to sign the current certificate
/// MUST be "sm2sig_sm3"". A connection of the profile checks it of the peer's certificate
/// before its verifier is asked, and a configuration of its own; the third rule, "The
/// certificate MUST be capable of signing", is the verifier's, as on any connection. The
/// key is decoded, and so known to be a point of the curve, when a signature is verified
/// with it.
///
/// # Errors
/// [`TLSError::BadCertificate`] if `end_entity` does not decode, and
/// [`TLSError::UnsupportedCertificate`], which is the alert of a certificate "of an
/// unsupported type" (RFC 9846 Section 6.2), if either rule fails.
pub fn check_certificate(end_entity: &[u8]) -> Result<(), TLSError> {
    let certificate = Certificate::from_der(end_entity)
        .map_err(|_| TLSError::BadCertificate("not one DER certificate"))?;
    if !is_sm2_key(&certificate.tbs().subject_public_key_info) {
        return Err(TLSError::UnsupportedCertificate("the key is not an SM2 key"));
    }
    if certificate.signature_algorithm.algorithm != oid::SM2_WITH_SM3 {
        return Err(TLSError::UnsupportedCertificate("the certificate is not signed with SM2"));
    }
    Ok(())
}

/// Whether `key` is an EC key on the SM2 curve.
fn is_sm2_key(key: &SubjectPublicKeyInfo<'_>) -> bool {
    key.algorithm.algorithm == oid::ID_EC_PUBLIC_KEY
        && matches!(&key.algorithm.parameters, Some(AlgorithmParameters::OID(c)) if *c == oid::SM2P256V1)
}

/// [`check_certificate`] of a credential's own certificate, for a configuration.
pub(crate) fn check_own_certificate(credential: &Credential<'_>) -> Result<(), TLSError> {
    credential
        .iter_der()
        .next()
        .ok_or(TLSError::InvalidInput("a credential's certificate does not decode"))
        .and_then(check_certificate)
        .map_err(|_| TLSError::InvalidInput("a credential's certificate is not of the profile"))
}

/// Which algorithms a configuration has: RFC 8998's four alone, or of them its scheme
/// alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Profile {
    /// RFC 9846's suites, with the groups that are not RFC 8998's and any scheme.
    Standard,
    /// RFC 8998's suites, group and scheme, alone.
    ShangMi,
}

impl Profile {
    /// The suites a configuration of the profile may have, in the order it has them by
    /// default.
    pub(crate) const fn suites(self) -> &'static [CipherSuite] {
        match self {
            Profile::Standard => &SUPPORTED_SUITES,
            Profile::ShangMi => &SHANGMI_SUITES,
        }
    }

    /// The groups it has by default.
    pub(crate) const fn groups(self) -> &'static [SupportedGroup] {
        match self {
            Profile::Standard => &DEFAULT_SUPPORTED_GROUPS,
            Profile::ShangMi => &GROUPS,
        }
    }

    /// The groups a client of it sends a key share for by default.
    pub(crate) const fn key_shares(self) -> &'static [SupportedGroup] {
        match self {
            Profile::Standard => &DEFAULT_KEY_SHARES,
            Profile::ShangMi => &GROUPS,
        }
    }

    /// Whether `group` is one a configuration of the profile may have.
    pub(crate) const fn has_group(self, group: SupportedGroup) -> bool {
        matches!(group, SupportedGroup::CurveSM2) == matches!(self, Profile::ShangMi)
    }

    /// Whether `scheme` is one a configuration of the profile may have.
    pub(crate) const fn has_scheme(self, scheme: SignatureScheme) -> bool {
        matches!(self, Profile::Standard) || matches!(scheme, SignatureScheme::SM2SIG_SM3)
    }
}
