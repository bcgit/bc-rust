//! How a client decides whether a server's certificates and its CertificateVerify are
//! acceptable (RFC 9846 Sections 4.5.1 and 4.5.2): the [`ServerCertificateVerifier`] a
//! [`ClientConfig`](crate::client::ClientConfig) is given, and [`PKIXServerVerifier`], the
//! one over `bouncycastle-pkix`'s path building and validation. A server that asks its
//! clients for certificates decides the same of theirs with a
//! [`ClientCertificateVerifier`], of which [`PKIXClientVerifier`] is the one over `pkix`.
//!
//! # 🚨 Security Considerations 🚨
//! A verifier is the whole of a peer's authentication; what each of its answers asserts
//! is on [`ServerCertificateVerifier`] and [`ClientCertificateVerifier`], and what the two
//! `pkix` verifiers do not check on them.

use crate::TLSError;
use crate::clock::{Clock, time_of};
use crate::codec::Writer;
use crate::codepoint::SignatureScheme;
use crate::handshake::messages::{Certificate as CertificateMessage, CertificateVerify};
use crate::hazmat::key_schedule::MAX_HASH_LEN;
use crate::shangmi;
use bouncycastle_core::traits::RNG;
use bouncycastle_digest::sha2::{SHA256, SHA384, SHA512};
use bouncycastle_modexp::rsa::{RSA2048, RSASSA_PSS};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{Any, OID, Tag, oid};
use bouncycastle_pkix::certpath::{
    CertPathBuilder, CertPathReason, PKIXBuilderParameters, PKIXParameters, TrustAnchor,
    X509CertSelector,
};
use bouncycastle_pkix::operator::{
    AnyKeyVerifierProvider, ContentVerifier, ContentVerifierProvider, Credential,
    PKIXSignatureAlgorithm, VerifierPolicy,
};
use bouncycastle_pkix::x509::{
    AlgorithmIdentifier, AlgorithmParameters, Certificate, CertificateList, KeyUsage, ServerName,
    Time, oid,
};
use bouncycastle_pqc::mldsa::{MLDSA44_SIG_LEN, MLDSA65_SIG_LEN, MLDSA87_SIG_LEN};
use core::time::Duration;

/// The signature schemes the two `pkix` verifiers take, in the order a client offers them
/// by default: those of a CertificateVerify, ML-DSA's (draft-ietf-tls-mldsa-06) and then
/// the classical ones, then the RSASSA-PKCS1-v1_5 ones, which "refer solely to
/// signatures which appear in certificates" (Section 4.3.3), and last RFC 8998's
/// `sm2sig_sm3`, which is not of its profile alone: see [`shangmi`].
pub const DEFAULT_SIGNATURE_SCHEMES: [SignatureScheme; 13] = [
    SignatureScheme::MLDSA44,
    SignatureScheme::MLDSA65,
    SignatureScheme::MLDSA87,
    SignatureScheme::ECDSA_SECP256R1_SHA256,
    SignatureScheme::ECDSA_SECP384R1_SHA384,
    SignatureScheme::ED25519,
    SignatureScheme::RSA_PSS_RSAE_SHA256,
    SignatureScheme::RSA_PSS_RSAE_SHA384,
    SignatureScheme::RSA_PSS_RSAE_SHA512,
    SignatureScheme::RSA_PKCS1_SHA256,
    SignatureScheme::RSA_PKCS1_SHA384,
    SignatureScheme::RSA_PKCS1_SHA512,
    SignatureScheme::SM2SIG_SM3,
];

/// What a signature scheme may sign (Section 4.3.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SchemeUse {
    /// A CertificateVerify, and certificates.
    Handshake,
    /// Certificates only: RSASSA-PKCS1-v1_5, which is "not defined for use in signed TLS
    /// handshake messages".
    Certificates,
    /// Certificates only, and last in an offer: the SHA-1 algorithms, which "Clients
    /// offering these values MUST list ... as the lowest priority".
    Legacy,
}

/// Whether `schemes` is a list to send in `signature_algorithms` (Section 4.3.3): not
/// empty, no scheme twice, each one [`scheme_use`] knows, one of them at least for a
/// CertificateVerify, and the SHA-1 ones, which "Clients offering these values MUST list
/// ... as the lowest priority (listed after all other algorithms in SignatureSchemeList)",
/// last.
pub(crate) fn schemes_to_offer(schemes: &[SignatureScheme]) -> bool {
    let uses = || schemes.iter().map(|scheme| scheme_use(*scheme));
    let legacy_from = uses().position(|u| u == Some(SchemeUse::Legacy)).unwrap_or(schemes.len());
    schemes.iter().enumerate().all(|(i, scheme)| !schemes[..i].contains(scheme))
        && uses().all(|u| u.is_some())
        && uses().any(|u| u == Some(SchemeUse::Handshake))
        && uses().skip(legacy_from).all(|u| u == Some(SchemeUse::Legacy))
}

/// Whether `der` is the DER encoding of one SEQUENCE and nothing more, which a
/// distinguished name is (RFC 5280 Section 4.1.2.4).
pub(crate) fn is_distinguished_name(der: &[u8]) -> bool {
    Any::from_der(der).is_ok_and(|name| name.tag() == Tag::SEQUENCE && name.constructed())
}

/// What `scheme` may sign: `None` for a code point that none of Section 4.3.3,
/// draft-ietf-tls-mldsa-06 and RFC 8998 defines, which is not offered.
pub(crate) const fn scheme_use(scheme: SignatureScheme) -> Option<SchemeUse> {
    match scheme {
        SignatureScheme::ECDSA_SECP256R1_SHA256
        | SignatureScheme::ECDSA_SECP384R1_SHA384
        | SignatureScheme::ECDSA_SECP521R1_SHA512
        | SignatureScheme::ED25519
        | SignatureScheme::ED448
        | SignatureScheme::RSA_PSS_RSAE_SHA256
        | SignatureScheme::RSA_PSS_RSAE_SHA384
        | SignatureScheme::RSA_PSS_RSAE_SHA512
        | SignatureScheme::RSA_PSS_PSS_SHA256
        | SignatureScheme::RSA_PSS_PSS_SHA384
        | SignatureScheme::RSA_PSS_PSS_SHA512
        | SignatureScheme::MLDSA44
        | SignatureScheme::MLDSA65
        | SignatureScheme::MLDSA87
        | SignatureScheme::SM2SIG_SM3 => Some(SchemeUse::Handshake),
        SignatureScheme::RSA_PKCS1_SHA256
        | SignatureScheme::RSA_PKCS1_SHA384
        | SignatureScheme::RSA_PKCS1_SHA512 => Some(SchemeUse::Certificates),
        SignatureScheme::RSA_PKCS1_SHA1 | SignatureScheme::ECDSA_SHA1 => Some(SchemeUse::Legacy),
        _ => None,
    }
}

/// Checks that `scheme` is one a CertificateVerify may be signed under and that it is the
/// scheme of the key in `end_entity`, a DER certificate (Sections 4.3.3 and 4.5.2). A
/// client does this before it asks its verifier for
/// [`verify_signature`](ServerCertificateVerifier::verify_signature).
///
/// - The RSASSA-PKCS1-v1_5 schemes "are not defined for use in signed TLS handshake
///   messages", and "The SHA-1 algorithm MUST NOT be used in any signatures of
///   CertificateVerify messages".
/// - An RSASSA-PSS RSAE scheme is for a key under the rsaEncryption OID and an RSASSA-PSS
///   PSS scheme for one under the RSASSA-PSS OID.
/// - An ECDSA scheme is for a key on "the corresponding curve", and an EdDSA scheme for a
///   key of its algorithm.
/// - An ML-DSA scheme is for a key of its parameter set: "The corresponding end-entity
///   certificate MUST use the corresponding AlgorithmIdentifier from Table 1 in its
///   SubjectPublicKeyInfo" (draft-ietf-tls-mldsa-06 Section 3.2).
/// - `sm2sig_sm3` is for an EC key on the SM2 curve: "SM2 MUST NOT select other elliptic
///   curves" (RFC 8998 Section 3.2.1).
///
/// # Errors
/// [`TLSError::IllegalParameter`] for a scheme that is not for a CertificateVerify or not
/// for the key, and [`TLSError::BadCertificate`] if `end_entity` does not decode.
pub fn check_certificate_verify_scheme(
    scheme: SignatureScheme,
    end_entity: &[u8],
) -> Result<(), TLSError> {
    if scheme_use(scheme) != Some(SchemeUse::Handshake) {
        return Err(TLSError::IllegalParameter("not a scheme of a CertificateVerify"));
    }
    let certificate = parse(end_entity)?;
    let spki = &certificate.tbs().subject_public_key_info;
    let key_is = |algorithm| spki.algorithm.algorithm == algorithm;
    let curve_is = |curve| {
        key_is(oid::ID_EC_PUBLIC_KEY)
            && matches!(&spki.algorithm.parameters, Some(AlgorithmParameters::OID(c)) if *c == curve)
    };
    let fits = match scheme {
        SignatureScheme::ECDSA_SECP256R1_SHA256 => curve_is(oid::SECP256R1),
        SignatureScheme::ECDSA_SECP384R1_SHA384 => curve_is(oid::SECP384R1),
        SignatureScheme::ECDSA_SECP521R1_SHA512 => curve_is(oid::SECP521R1),
        SignatureScheme::ED25519 => key_is(oid::ID_ED25519),
        SignatureScheme::ED448 => key_is(oid::ID_ED448),
        SignatureScheme::MLDSA44 => key_is(oid::ID_ML_DSA_44),
        SignatureScheme::MLDSA65 => key_is(oid::ID_ML_DSA_65),
        SignatureScheme::MLDSA87 => key_is(oid::ID_ML_DSA_87),
        SignatureScheme::SM2SIG_SM3 => curve_is(oid::SM2P256V1),
        SignatureScheme::RSA_PSS_RSAE_SHA256
        | SignatureScheme::RSA_PSS_RSAE_SHA384
        | SignatureScheme::RSA_PSS_RSAE_SHA512 => key_is(oid::RSA_ENCRYPTION),
        _ => key_is(oid::ID_RSASSA_PSS),
    };
    if fits {
        Ok(())
    } else {
        Err(TLSError::IllegalParameter("the scheme is not the certificate key's"))
    }
}

/// The signature algorithm identifier a CertificateVerify under `scheme` is made and
/// checked with, for the schemes this crate signs and verifies: it names the hash, the
/// mask and the salt length, not the key. ML-DSA's is the one of its parameter set
/// (draft-ietf-tls-mldsa-06 Table 1), under which `pkix` signs and verifies as the draft's
/// Section 3.2 has it: ML-DSA itself and not HashML-DSA, and "The context (ctx) parameter
/// MUST be the empty string". `sm2sig_sm3`'s is SM2 with SM3, whose signer's identifier is
/// not in it: see [`shangmi::SM2_SIGNER_ID`].
pub(crate) fn scheme_algorithm(scheme: SignatureScheme) -> Option<AlgorithmIdentifier<'static>> {
    Some(match scheme {
        SignatureScheme::ECDSA_SECP256R1_SHA256 => AlgorithmIdentifier::new(oid::ECDSA_WITH_SHA256),
        SignatureScheme::ECDSA_SECP384R1_SHA384 => AlgorithmIdentifier::new(oid::ECDSA_WITH_SHA384),
        SignatureScheme::ED25519 => AlgorithmIdentifier::new(oid::ID_ED25519),
        SignatureScheme::MLDSA44 => AlgorithmIdentifier::new(oid::ID_ML_DSA_44),
        SignatureScheme::MLDSA65 => AlgorithmIdentifier::new(oid::ID_ML_DSA_65),
        SignatureScheme::MLDSA87 => AlgorithmIdentifier::new(oid::ID_ML_DSA_87),
        SignatureScheme::SM2SIG_SM3 => AlgorithmIdentifier::new(oid::SM2_WITH_SM3),
        SignatureScheme::RSA_PSS_RSAE_SHA256 => {
            <RSASSA_PSS<RSA2048, SHA256> as PKIXSignatureAlgorithm<256>>::algorithm_identifier()
        }
        SignatureScheme::RSA_PSS_RSAE_SHA384 => {
            <RSASSA_PSS<RSA2048, SHA384> as PKIXSignatureAlgorithm<256>>::algorithm_identifier()
        }
        SignatureScheme::RSA_PSS_RSAE_SHA512 => {
            <RSASSA_PSS<RSA2048, SHA512> as PKIXSignatureAlgorithm<256>>::algorithm_identifier()
        }
        _ => return None,
    })
}

/// The longest signature a credential's key may make: an ML-DSA-87 one, of 4627 octets.
/// An RSA one under a 4096-bit modulus is 512.
pub const MAX_SIGNATURE_LEN: usize = MLDSA87_SIG_LEN;

const _: () = assert!(MLDSA44_SIG_LEN <= MAX_SIGNATURE_LEN && MLDSA65_SIG_LEN <= MAX_SIGNATURE_LEN);
const _: () = assert!(512 <= MAX_SIGNATURE_LEN && MAX_SIGNATURE_LEN <= 0xFFFF);

/// Writes a CertificateVerify under `scheme` by the credential's key over `content`, the
/// signature made where it goes in the message.
pub(crate) fn certificate_verify_out(
    writer: &mut Writer<'_>,
    credential: &Credential<'_>,
    scheme: SignatureScheme,
    content: &[u8],
    rng: &mut dyn RNG,
) -> Result<(), TLSError> {
    let algorithm = scheme_algorithm(scheme)
        .ok_or(TLSError::Signing("the scheme is not one that is signed under"))?;
    let key = credential.key();
    CertificateVerify::write_with(writer, scheme, key.max_signature_len(), |signature| {
        key.sign_out(content, &algorithm, rng, signature)
            .map_err(|_| TLSError::Signing("the credential's key did not sign"))
    })
    .map_err(|error| match error {
        TLSError::InvalidForSending(_) => TLSError::Signing("a signature too long"),
        error => error,
    })
}

/// The context string of a server's CertificateVerify (Section 4.5.2).
pub(crate) const SERVER_CONTEXT: &[u8; 33] = b"TLS 1.3, server CertificateVerify";

/// The context string of a client's CertificateVerify (Section 4.5.2).
pub(crate) const CLIENT_CONTEXT: &[u8; 33] = b"TLS 1.3, client CertificateVerify";

/// The longest content a CertificateVerify's signature is over.
pub(crate) const SIGNED_CONTENT_LEN: usize = 64 + 33 + 1 + MAX_HASH_LEN;

/// Writes the content a CertificateVerify's signature is over into the front of `out` and
/// returns its length: "A string that consists of octet 32 (0x20) repeated 64 times", "The
/// context string", "A single 0 byte which serves as the separator" and "The content to
/// be signed", which is the transcript hash (Section 4.5.2).
pub(crate) fn signed_content_out(
    context: &[u8; 33],
    transcript_hash: &[u8],
    out: &mut [u8; SIGNED_CONTENT_LEN],
) -> usize {
    let hash = &transcript_hash[..transcript_hash.len().min(MAX_HASH_LEN)];
    out.fill(0);
    out[..64].fill(0x20);
    out[64..97].copy_from_slice(context);
    out[98..][..hash.len()].copy_from_slice(hash);
    98 + hash.len()
}

/// The key's own certificate of a credential.
pub(crate) fn end_entity<'a>(credential: &Credential<'a>) -> Option<&'a [u8]> {
    credential.iter_der().next()
}

/// Whether a CertificateVerify under `scheme` is one the credential's key makes: the
/// scheme is for the key of its certificate (Section 4.5.2), and this crate signs it.
pub(crate) fn signs_under(credential: &Credential<'_>, scheme: SignatureScheme) -> bool {
    scheme_algorithm(scheme).is_some()
        && end_entity(credential)
            .is_some_and(|der| check_certificate_verify_scheme(scheme, der).is_ok())
}

/// The checks of a credential that a configuration is given: it has a certificate, which
/// decodes and is for its key's algorithm, and its signatures are no longer than
/// [`MAX_SIGNATURE_LEN`]. The algorithm is compared, and for an EC key the curve, which
/// is what its parameters name; no other algorithm here has parameters that tell one
/// key from another, and `rsaEncryption`'s NULL is written by some and left out by
/// others. The key itself is behind its handle and is not compared with the
/// certificate's: another key of the algorithm signs a CertificateVerify that the peer
/// refuses with `decrypt_error`.
pub(crate) fn check_credential(credential: &Credential<'_>) -> Result<(), TLSError> {
    let certificate = end_entity(credential)
        .and_then(|der| Certificate::from_der(der).ok())
        .ok_or(TLSError::InvalidInput("a credential's certificate does not decode"))?;
    let key = credential.key();
    let (of_certificate, of_key) =
        (&certificate.tbs().subject_public_key_info.algorithm, key.algorithm());
    let parameters_differ = of_key.algorithm == oid::ID_EC_PUBLIC_KEY
        && of_key.parameters.is_some()
        && of_key.parameters != of_certificate.parameters;
    if of_certificate.algorithm != of_key.algorithm || parameters_differ {
        return Err(TLSError::InvalidInput("a credential's certificate is not its key's"));
    }
    if key.max_signature_len() > MAX_SIGNATURE_LEN {
        return Err(TLSError::InvalidInput("a credential's signatures are too long"));
    }
    Ok(())
}

/// What a credential's key signs is checked with its certificate's key, which a
/// configuration cannot do without the key signing: [`ClientConfig`](crate::client::ClientConfig)
/// and [`ServerConfig`](crate::server::ServerConfig) compare the algorithms alone, and
/// another key of the algorithm is then refused by the peer with `decrypt_error`. The
/// signature is under the first of [`DEFAULT_SIGNATURE_SCHEMES`] the key is for, over a
/// fixed message that is not a CertificateVerify's content.
///
/// An SM2 key's signature is verified under [`shangmi::SM2_SIGNER_ID`], so a credential
/// whose handle signs under another identifier is refused here, as a peer would refuse it:
/// one made by [`shangmi::private_key_handle`] signs under the right one.
///
/// # Errors
/// [`TLSError::InvalidInput`] if the signature does not verify, for a credential a
/// configuration refuses, and for one with no scheme its key signs a CertificateVerify
/// under; [`TLSError::Signing`] if the key did not sign, as an ECDSA key does not under an
/// `rng` that offers less security strength than its curve (192 bits for P-384, 256 for
/// P-521), here or in a handshake.
pub fn check_credential_key(
    credential: &Credential<'_>,
    rng: &mut dyn RNG,
) -> Result<(), TLSError> {
    const MESSAGE: &[u8] = b"bouncycastle-tls: a credential's key and certificate";
    check_credential(credential)?;
    let certificate = end_entity(credential)
        .ok_or(TLSError::InvalidInput("a credential's certificate does not decode"))?;
    let scheme = DEFAULT_SIGNATURE_SCHEMES
        .into_iter()
        .find(|scheme| signs_under(credential, *scheme))
        .ok_or(TLSError::InvalidInput("a credential's key signs under no scheme served"))?;
    let algorithm = scheme_algorithm(scheme)
        .ok_or(TLSError::Signing("the scheme is not one that is signed under"))?;
    let key = credential.key();
    let mut signature = [0u8; MAX_SIGNATURE_LEN];
    let room = signature
        .get_mut(..key.max_signature_len())
        .ok_or(TLSError::InvalidInput("a credential's signatures are too long"))?;
    let len = key
        .sign_out(MESSAGE, &algorithm, rng, room)
        .map_err(|_| TLSError::Signing("the credential's key did not sign"))?;
    let signature = signature.get(..len).unwrap_or(&[]);
    verify_signature(VerifierPolicy::new(), certificate, scheme, MESSAGE, signature).map_err(|_| {
        if scheme == SignatureScheme::SM2SIG_SM3 {
            TLSError::InvalidInput(
                "an SM2 credential's key is not its certificate's, or signs under another \
                 identifier than a CertificateVerify's",
            )
        } else {
            TLSError::InvalidInput("a credential's key is not its certificate's key")
        }
    })
}

/// What a client asks of a server's authentication. The client has checked the message
/// syntax and that the list is not empty, and for a CertificateVerify that the scheme is
/// one it offered and, by [`check_certificate_verify_scheme`], one for the certificate's
/// key. Everything else about the certificates is decided here.
///
/// # 🚨 Security Considerations 🚨
/// The two methods are all of the server's authentication: a connection is to whoever
/// they accept.
/// - `Ok(())` from [`verify_certificates`](Self::verify_certificates) says that the first
///   certificate is `server_name`'s, is valid now, may be used to sign as a TLS server,
///   and has a path to an issuer the caller trusts. None of that is checked anywhere
///   else.
/// - `Ok(())` from [`verify_signature`](Self::verify_signature) says that `signature` is
///   the signature of `content`, the whole of it, under `scheme` and the key of
///   `end_entity`. An implementation that does not serve a scheme returns an error for
///   it, and names only schemes it does serve in
///   [`supported_schemes`](Self::supported_schemes).
pub trait ServerCertificateVerifier: Sync {
    /// The signature schemes this verifier checks, in a CertificateVerify or in
    /// certificates, in the order a client offers them by default: what a
    /// configuration's schemes are taken from (Section 4.3.3).
    fn supported_schemes(&self) -> &[SignatureScheme];

    /// Decides whether the server's Certificate message is acceptable for `server_name`:
    /// the first entry is the server's own certificate, and the rest are to help in
    /// building its path.
    ///
    /// # Errors
    /// One of the certificate errors of [`TLSError`], whose alert ends the handshake.
    fn verify_certificates(
        &self,
        certificates: &CertificateMessage<'_>,
        server_name: &ServerName<'_>,
    ) -> Result<(), TLSError>;

    /// Checks `signature`, a CertificateVerify's under `scheme`, over `content` with the
    /// key of `end_entity`, the certificate
    /// [`verify_certificates`](Self::verify_certificates) accepted. An `sm2sig_sm3`
    /// signature is verified under [`shangmi::SM2_SIGNER_ID`] and no other identifier,
    /// the one of the certificates' signatures among them (RFC 8998 Section 3.2.1).
    ///
    /// # Errors
    /// [`TLSError::SignatureMismatch`] if it does not verify, and
    /// [`TLSError::IllegalParameter`] for a scheme that is not served.
    fn verify_signature(
        &self,
        end_entity: &[u8],
        scheme: SignatureScheme,
        content: &[u8],
        signature: &[u8],
    ) -> Result<(), TLSError>;
}

/// What a server asks of a client's authentication, when it asks for any. The server has
/// checked the message syntax and that the list is not empty, and for a CertificateVerify
/// that the scheme is one its CertificateRequest listed, which are the
/// [`supported_schemes`](Self::supported_schemes) or, under RFC 8998's profile,
/// `sm2sig_sm3` of them, and, by [`check_certificate_verify_scheme`], one for the
/// certificate's key. Everything else about the certificates is decided here.
///
/// # 🚨 Security Considerations 🚨
/// The two methods are all of the client's authentication: the peer is whoever they
/// accept.
/// - `Ok(())` from [`verify_certificates`](Self::verify_certificates) says that the first
///   certificate is valid now, may be used to sign as a TLS client, and has a path to an
///   issuer the caller trusts. It says nothing of the entries after the first, which
///   are the client's unverified suggestions for that path, and nothing of what the
///   client may do: the certificate is the server's to read, with
///   [`peer_end_entity`](crate::server::ServerConnection::peer_end_entity), and to
///   authorize by.
/// - `Ok(())` from [`verify_signature`](Self::verify_signature) says what
///   [`ServerCertificateVerifier::verify_signature`] does.
pub trait ClientCertificateVerifier: Sync {
    /// The signature schemes this verifier checks, in a CertificateVerify or in
    /// certificates: the `signature_algorithms` of the CertificateRequest (Section
    /// 4.4.2), of which a configuration of RFC 8998's profile lists `sm2sig_sm3` alone.
    fn supported_schemes(&self) -> &[SignatureScheme];

    /// The distinguished names of the `certificate_authorities` of the CertificateRequest
    /// (Section 4.3.4), each the DER encoding of one; none to send no such extension. They
    /// guide the client's choice of a certificate and limit nothing here.
    fn certificate_authorities(&self) -> &[&[u8]] {
        &[]
    }

    /// Decides whether the client's Certificate message is acceptable: the first entry is
    /// the client's own certificate, and the rest are to help in building its path.
    ///
    /// # Errors
    /// One of the certificate errors of [`TLSError`], whose alert ends the handshake.
    fn verify_certificates(&self, certificates: &CertificateMessage<'_>) -> Result<(), TLSError>;

    /// Checks `signature`, a CertificateVerify's under `scheme`, over `content` with the
    /// key of `end_entity`, the certificate
    /// [`verify_certificates`](Self::verify_certificates) accepted. An `sm2sig_sm3`
    /// signature is verified under [`shangmi::SM2_SIGNER_ID`] and no other identifier,
    /// the one of the certificates' signatures among them (RFC 8998 Section 3.2.1).
    ///
    /// # Errors
    /// [`TLSError::SignatureMismatch`] if it does not verify, and
    /// [`TLSError::IllegalParameter`] for a scheme that is not served.
    fn verify_signature(
        &self,
        end_entity: &[u8],
        scheme: SignatureScheme,
        content: &[u8],
        signature: &[u8],
    ) -> Result<(), TLSError>;
}

/// The most certificates of a Certificate message that are looked at, the server's own
/// included; any after them are ignored. One after the first that is not a DER certificate
/// is passed over, and is one of them. It is also the longest path that is built.
pub const MAX_CERTIFICATES: usize = 8;

// The verifiers are shared between threads; see `Clock` for what is not.
const _: fn() = || {
    fn shared<T: Send + Sync>() {}
    shared::<PKIXServerVerifier<'_>>();
    shared::<PKIXClientVerifier<'_>>();
};

/// Server authentication by RFC 5280 path validation to one of a set of trust anchors at
/// the time of the handshake, the certificate's name checked by RFC 9525's rules.
///
/// # 🚨 Security Considerations 🚨
/// - Revocation is checked only against CRLs given with
///   [`with_crls`](Self::with_crls): a Certificate message carries none and nothing is
///   fetched, so without them a revoked certificate is accepted.
/// - The time is what the caller's [`Clock`] says it is: a clock an attacker can
///   set makes an expired certificate valid.
/// - RSA keys of 2048, 3072 and 4096 bits are served, and no others.
/// - A path may mix ML-DSA and classical keys: it is as strong as the weakest signature
///   in it, which a [`VerifierPolicy`] can narrow. It may use any signature algorithm `pkix`
///   is built with, LMS and SLH-DSA included, which this crate has no signature scheme for,
///   unless the policy leaves it out.
/// - An SM2 signature in a path is verified under one identifier, the policy's or the
///   default, and an `sm2sig_sm3` CertificateVerify under [`shangmi::SM2_SIGNER_ID`]
///   whatever the policy names:
///   "the SM2 identifier used in a certificate signature depends on the certificate
///   authority (CA) who signs that certificate" (RFC 8998 Section 3.2.1), and a
///   certificate does not say which, so a path whose issuers signed under different
///   identifiers does not validate.
/// - The configuration's signature schemes are what the server is told, and are not a
///   limit on the signatures of a path: a server with no other chain "SHOULD continue the
///   handshake by sending a certificate chain of its choice that may include algorithms
///   that are not known to be supported by the client", and it is for a receiver that
///   "cannot construct an acceptable chain" to refuse (RFC 9846 Section 4.5.1.2). What
///   is acceptable here is the [`VerifierPolicy`]'s, less MD5 and SHA-1.
#[derive(Clone, Copy)]
pub struct PKIXServerVerifier<'a> {
    trust_anchors: &'a [TrustAnchor<'a>],
    clock: &'a dyn Clock,
    policy: VerifierPolicy<'a>,
    crls: Option<&'a [CertificateList<'a>]>,
    max_crl_age: Option<Duration>,
}

impl core::fmt::Debug for PKIXServerVerifier<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PKIXServerVerifier")
            .field("trust_anchors", &self.trust_anchors)
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl<'a> PKIXServerVerifier<'a> {
    /// A verifier that accepts paths to `trust_anchors` that are valid when `clock` is
    /// asked, which is as each server's certificates are decided on.
    pub const fn new(trust_anchors: &'a [TrustAnchor<'a>], clock: &'a dyn Clock) -> Self {
        PKIXServerVerifier {
            trust_anchors,
            clock,
            policy: VerifierPolicy::new(),
            crls: None,
            max_crl_age: None,
        }
    }

    /// Narrows the signature algorithms, curves and RSA sizes accepted, of the path's
    /// certificates and of the CertificateVerify.
    #[must_use]
    pub const fn with_policy(mut self, policy: VerifierPolicy<'a>) -> Self {
        self.policy = policy;
        self
    }

    /// Checks the revocation status of every certificate of a path against `crls`, as
    /// RFC 5280 Section 6.3 has it. A certificate that one of them lists is refused with
    /// `certificate_revoked`, and one whose status they do not settle with
    /// `certificate_unknown`: an empty `crls` refuses every path. A CRL is used from 15
    /// minutes before its `thisUpdate`, which allows for its issuer's clock, until its
    /// `nextUpdate` or the age [`with_max_crl_age`](Self::with_max_crl_age) sets,
    /// whichever comes first, and one with no `nextUpdate` only under such an age. Every
    /// path is refused once the CRLs given are out of date; a later CRL takes a new
    /// verifier and configuration.
    #[must_use]
    pub const fn with_crls(mut self, crls: &'a [CertificateList<'a>]) -> Self {
        self.crls = Some(crls);
        self
    }

    /// The greatest age of a CRL that is used, counted from its `thisUpdate` to the time
    /// of the handshake, as [`PKIXParameters::with_max_crl_age`] has it. `None`, as it is
    /// to begin with, is no limit but each CRL's `nextUpdate`.
    #[must_use]
    pub const fn with_max_crl_age(mut self, max_crl_age: Option<Duration>) -> Self {
        self.max_crl_age = max_crl_age;
        self
    }
}

/// Client authentication by RFC 5280 path validation to one of a set of trust anchors at
/// the time of the handshake, of a certificate that may be used for TLS client
/// authentication.
///
/// # 🚨 Security Considerations 🚨
/// - No name is checked: any client with a path to a trust anchor is accepted, and who
///   it is, and what it may do, are the application's to read from its certificate.
/// - Revocation, the time, the RSA sizes and the signatures of a path are as for
///   [`PKIXServerVerifier`].
#[derive(Clone, Copy)]
pub struct PKIXClientVerifier<'a> {
    trust_anchors: &'a [TrustAnchor<'a>],
    clock: &'a dyn Clock,
    policy: VerifierPolicy<'a>,
    crls: Option<&'a [CertificateList<'a>]>,
    max_crl_age: Option<Duration>,
    certificate_authorities: &'a [&'a [u8]],
}

impl core::fmt::Debug for PKIXClientVerifier<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PKIXClientVerifier")
            .field("trust_anchors", &self.trust_anchors)
            .field("policy", &self.policy)
            .field("certificate_authorities", &self.certificate_authorities)
            .finish_non_exhaustive()
    }
}

impl<'a> PKIXClientVerifier<'a> {
    /// A verifier that accepts paths to `trust_anchors` that are valid when `clock` is
    /// asked, which is as each client's certificates are decided on.
    pub const fn new(trust_anchors: &'a [TrustAnchor<'a>], clock: &'a dyn Clock) -> Self {
        PKIXClientVerifier {
            trust_anchors,
            clock,
            policy: VerifierPolicy::new(),
            crls: None,
            max_crl_age: None,
            certificate_authorities: &[],
        }
    }

    /// Narrows the signature algorithms, curves and RSA sizes accepted, of the path's
    /// certificates and of the CertificateVerify.
    #[must_use]
    pub const fn with_policy(mut self, policy: VerifierPolicy<'a>) -> Self {
        self.policy = policy;
        self
    }

    /// Checks the revocation status of every certificate of a path against `crls`, as
    /// RFC 5280 Section 6.3 has it. A certificate that one of them lists is refused with
    /// `certificate_revoked`, and one whose status they do not settle with
    /// `certificate_unknown`: an empty `crls` refuses every path. A CRL is used from 15
    /// minutes before its `thisUpdate`, which allows for its issuer's clock, until its
    /// `nextUpdate` or the age [`with_max_crl_age`](Self::with_max_crl_age) sets,
    /// whichever comes first, and one with no `nextUpdate` only under such an age. Every
    /// path is refused once the CRLs given are out of date; a later CRL takes a new
    /// verifier and configuration.
    #[must_use]
    pub const fn with_crls(mut self, crls: &'a [CertificateList<'a>]) -> Self {
        self.crls = Some(crls);
        self
    }

    /// The greatest age of a CRL that is used, counted from its `thisUpdate` to the time
    /// of the handshake, as [`PKIXParameters::with_max_crl_age`] has it. `None`, as it is
    /// to begin with, is no limit but each CRL's `nextUpdate`.
    #[must_use]
    pub const fn with_max_crl_age(mut self, max_crl_age: Option<Duration>) -> Self {
        self.max_crl_age = max_crl_age;
        self
    }

    /// Names `names` in the CertificateRequest's `certificate_authorities`, each the DER
    /// encoding of a distinguished name of at most 65535 octets, which a configuration
    /// checks as it is given the verifier. They are the caller's: the trust anchors are
    /// not read for them.
    #[must_use]
    pub const fn with_certificate_authorities(mut self, names: &'a [&'a [u8]]) -> Self {
        self.certificate_authorities = names;
        self
    }
}

impl ClientCertificateVerifier for PKIXClientVerifier<'_> {
    fn supported_schemes(&self) -> &[SignatureScheme] {
        &DEFAULT_SIGNATURE_SCHEMES
    }

    fn certificate_authorities(&self) -> &[&[u8]] {
        self.certificate_authorities
    }

    fn verify_certificates(&self, certificates: &CertificateMessage<'_>) -> Result<(), TLSError> {
        let path = Path {
            trust_anchors: self.trust_anchors,
            time: time_of(self.clock),
            policy: self.policy,
            crls: self.crls,
            max_crl_age: self.max_crl_age,
        };
        path.verify(certificates, &oid::ID_KP_CLIENT_AUTH, None)
    }

    fn verify_signature(
        &self,
        end_entity: &[u8],
        scheme: SignatureScheme,
        content: &[u8],
        signature: &[u8],
    ) -> Result<(), TLSError> {
        verify_signature(self.policy, end_entity, scheme, content, signature)
    }
}

fn parse(der: &[u8]) -> Result<Certificate<'_>, TLSError> {
    Certificate::from_der(der).map_err(|_| TLSError::BadCertificate("not a DER certificate"))
}

/// `md5WithRSAEncryption`, `{ pkcs-1 4 }` (RFC 3279 Section 2.2.1).
const MD5_WITH_RSA_ENCRYPTION: OID<'static> = oid!("1.2.840.113549.1.1.4");
/// `id-dsa-with-sha1` (RFC 3279 Section 2.2.2).
const ID_DSA_WITH_SHA1: OID<'static> = oid!("1.2.840.10040.4.3");
/// `ecdsa-with-SHA1`, `{ id-ecSigType 1 }` (RFC 3279 Section 2.2.3).
const ECDSA_WITH_SHA1: OID<'static> = oid!("1.2.840.10045.4.1");

/// Whether `certificate` is signed under an MD5 or a SHA-1 algorithm by another: "endpoints
/// can accept these algorithms for certificates that are self-signed or are trust anchors"
/// (Section 4.5.1.3).
fn has_legacy_signature(certificate: &Certificate<'_>) -> bool {
    let legacy =
        [MD5_WITH_RSA_ENCRYPTION, oid::SHA1_WITH_RSA_ENCRYPTION, ID_DSA_WITH_SHA1, ECDSA_WITH_SHA1];
    legacy.contains(&certificate.signature_algorithm.algorithm)
        && certificate.tbs().issuer != certificate.tbs().subject
}

/// The alert of a path that was refused (Section 6.2). `legacy` is whether a certificate
/// that was given is signed under MD5 or SHA-1.
fn path_error(reason: &CertPathReason, legacy: bool) -> TLSError {
    match reason {
        CertPathReason::Expired | CertPathReason::NotYetValid => TLSError::CertificateExpired,
        CertPathReason::Revoked(_) => TLSError::CertificateRevoked,
        CertPathReason::NoTrustAnchor | CertPathReason::NoPath => TLSError::UnknownCA,
        CertPathReason::InvalidSignature | CertPathReason::Malformed(_) => {
            TLSError::BadCertificate("a certificate of the path is corrupt or does not verify")
        }
        // "Any endpoint receiving any certificate which it would need to validate using
        // any signature algorithm using an MD5 hash MUST abort the handshake with a
        // "bad_certificate" alert", and for SHA-1 that is "RECOMMENDED" (Section 4.5.1.3).
        // Neither is an algorithm served here, which is how such a path is refused.
        CertPathReason::AlgorithmConstrained if legacy => {
            TLSError::BadCertificate("a certificate signed under MD5 or SHA-1")
        }
        CertPathReason::AlgorithmConstrained => {
            TLSError::UnsupportedCertificate("an algorithm of the path is not accepted")
        }
        CertPathReason::KeyUsageNotForKey => {
            TLSError::UnsupportedCertificate("a key usage is not one for its key")
        }
        _ => TLSError::CertificateUnknown("the path does not validate"),
    }
}

/// What a path is validated against.
struct Path<'a> {
    trust_anchors: &'a [TrustAnchor<'a>],
    time: Time,
    policy: VerifierPolicy<'a>,
    /// The CRLs revocation is checked against; `None` is revocation not checked.
    crls: Option<&'a [CertificateList<'a>]>,
    /// The greatest age of a CRL that is used, if there is to be one.
    max_crl_age: Option<Duration>,
}

impl Path<'_> {
    /// Decides whether a Certificate message's first certificate may sign as a TLS peer
    /// of `purpose`, is `server_name`'s if there is one to be, and has a path to a trust
    /// anchor; the rest of the certificates are to help in building it.
    fn verify(
        &self,
        certificates: &CertificateMessage<'_>,
        purpose: &OID<'_>,
        server_name: Option<&ServerName<'_>>,
    ) -> Result<(), TLSError> {
        let mut entries = certificates.entries();
        let first = entries.next().ok_or(TLSError::Decode("no certificates"))?;
        let end_entity = parse(first.cert_data)?;
        // "all implementations SHOULD be prepared to handle potentially extraneous
        // certificates and arbitrary orderings" (Section 4.5.1): the rest are candidates,
        // not a path, and one that is not a DER certificate is no candidate. It is one of
        // the `MAX_CERTIFICATES` looked at all the same, and the first `count` of `others`
        // are the ones that were read.
        let mut others: [Certificate<'_>; MAX_CERTIFICATES - 1] =
            core::array::from_fn(|_| end_entity.clone());
        let mut count = 0;
        for entry in entries.take(MAX_CERTIFICATES - 1) {
            if let (Ok(certificate), Some(slot)) = (parse(entry.cert_data), others.get_mut(count)) {
                *slot = certificate;
                count += 1;
            }
        }
        let others = others.get(..count).unwrap_or(&[]);

        // "The end-entity certificate MUST allow the key to be used for signing ... That
        // is, the digitalSignature bit MUST be set if the Key Usage extension is present"
        // (Section 4.5.1.2).
        let signs = end_entity
            .key_usage_allows(KeyUsage::digitalSignature)
            .map_err(|_| TLSError::BadCertificate("an extension does not decode"))?;
        if !signs {
            return Err(TLSError::UnsupportedCertificate("the key is not for signatures"));
        }
        // RFC 5280 Section 4.2.1.12: with the extension, "the certificate MUST only be
        // used for one of the purposes indicated".
        let extended = end_entity
            .extensions()
            .map(|extensions| extensions.extended_key_usage())
            .transpose()
            .map_err(|_| TLSError::BadCertificate("an extension does not decode"))?
            .flatten();
        if let Some(purposes) = extended {
            let has = |purpose| {
                let listed = purposes.has(purpose);
                listed.map_err(|_| TLSError::BadCertificate("an extension does not decode"))
            };
            if !has(purpose)? && !has(&oid::ANY_EXTENDED_KEY_USAGE)? {
                return Err(TLSError::UnsupportedCertificate("not for this authentication"));
            }
        }

        if let Some(server_name) = server_name {
            end_entity
                .verify_server_name(server_name)
                .map_err(|_| TLSError::BadCertificate("not issued to the server's name"))?;
        }

        let parameters = PKIXParameters::new(self.trust_anchors, self.time.clone())
            .with_revocation_enabled(self.crls.is_some())
            .with_crls(self.crls.unwrap_or(&[]))
            .with_max_crl_age(self.max_crl_age)
            .with_certificates(others)
            .with_verifier_policy(self.policy);
        let parameters = PKIXBuilderParameters::new(
            parameters,
            X509CertSelector::new().with_certificate(&end_entity),
        );
        let mut storage: [Option<Certificate<'_>>; MAX_CERTIFICATES] =
            [const { None }; MAX_CERTIFICATES];
        let legacy = has_legacy_signature(&end_entity) || others.iter().any(has_legacy_signature);
        CertPathBuilder::new()
            .build(&parameters, &mut storage)
            .map(drop)
            .map_err(|e| path_error(e.reason(), legacy))
    }
}

/// Checks `signature`, a CertificateVerify's under `scheme`, over `content` with the key
/// of `end_entity`, within `policy`. An `sm2sig_sm3` signature is under the identifier of
/// RFC 8998 Section 3.2.1, [`shangmi::SM2_SIGNER_ID`], whatever identifier `policy` has
/// for a path's certificates.
fn verify_signature(
    policy: VerifierPolicy<'_>,
    end_entity: &[u8],
    scheme: SignatureScheme,
    content: &[u8],
    signature: &[u8],
) -> Result<(), TLSError> {
    let algorithm = scheme_algorithm(scheme)
        .ok_or(TLSError::IllegalParameter("not a CertificateVerify scheme served"))?;
    // A caller other than a client may not have checked the scheme against the key.
    check_certificate_verify_scheme(scheme, end_entity)?;
    let policy = if scheme == SignatureScheme::SM2SIG_SM3 {
        policy
            .sm2_signer_id(shangmi::SM2_SIGNER_ID.0)
            .map_err(|_| TLSError::IllegalParameter("not a CertificateVerify scheme served"))?
    } else {
        policy
    };
    let certificate = parse(end_entity)?;
    let spki = &certificate.tbs().subject_public_key_info;
    // A provider is as large as the largest key served, and each result it is taken out of
    // and put into is one more of it in this frame: it goes from the first to
    // `with_policy`, and is used where that returns it.
    let Ok(provider) = AnyKeyVerifierProvider::from_spki(spki) else {
        return Err(TLSError::UnsupportedCertificate("the key is not one served"));
    };
    let provider = provider.with_policy(policy);
    let Ok(provider) = &provider else {
        return Err(TLSError::UnsupportedCertificate("the key is not accepted by policy"));
    };
    let mut verifier = provider.verifier(&algorithm, signature).map_err(|e| match e {
        PKIXError::NotAcceptedByPolicy => {
            TLSError::UnsupportedCertificate("the scheme is not accepted by policy")
        }
        _ => TLSError::SignatureMismatch,
    })?;
    verifier.do_update(content);
    verifier.do_verify_final().map_err(|_| TLSError::SignatureMismatch)
}

impl ServerCertificateVerifier for PKIXServerVerifier<'_> {
    fn supported_schemes(&self) -> &[SignatureScheme] {
        &DEFAULT_SIGNATURE_SCHEMES
    }

    fn verify_certificates(
        &self,
        certificates: &CertificateMessage<'_>,
        server_name: &ServerName<'_>,
    ) -> Result<(), TLSError> {
        let path = Path {
            trust_anchors: self.trust_anchors,
            time: time_of(self.clock),
            policy: self.policy,
            crls: self.crls,
            max_crl_age: self.max_crl_age,
        };
        path.verify(certificates, &oid::ID_KP_SERVER_AUTH, Some(server_name))
    }

    fn verify_signature(
        &self,
        end_entity: &[u8],
        scheme: SignatureScheme,
        content: &[u8],
        signature: &[u8],
    ) -> Result<(), TLSError> {
        verify_signature(self.policy, end_entity, scheme, content, signature)
    }
}
