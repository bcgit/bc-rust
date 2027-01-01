//! The object identifiers of RFC 5652 this module names, each in its dotted form
//! through the `asn1` module's `oid!` and checked arc by arc in
//! `tests/cms_content/cms_oid_tests.rs`.

use crate::asn1::{OID, oid};

/// `id-ct-contentInfo ::= { iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) pkcs9(9)
/// smime(16) ct(1) 6 }` (RFC 5652 Section 3).
pub const ID_CT_CONTENT_INFO: OID<'static> = oid!("1.2.840.113549.1.9.16.1.6");

/// `id-data ::= { iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) pkcs7(7) 1 }`, the
/// content type of arbitrary octets (RFC 5652 Section 4).
pub const ID_DATA: OID<'static> = oid!("1.2.840.113549.1.7.1");

/// `id-signedData ::= { iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) pkcs7(7) 2 }`
/// (RFC 5652 Section 5.1).
pub const ID_SIGNED_DATA: OID<'static> = oid!("1.2.840.113549.1.7.2");

/// `id-contentType ::= { iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) pkcs9(9) 3 }`,
/// the content-type attribute (RFC 5652 Section 11.1).
pub const ID_CONTENT_TYPE: OID<'static> = oid!("1.2.840.113549.1.9.3");

/// `id-messageDigest ::= { iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) pkcs9(9) 4 }`,
/// the message-digest attribute (RFC 5652 Section 11.2).
pub const ID_MESSAGE_DIGEST: OID<'static> = oid!("1.2.840.113549.1.9.4");

/// `id-encryptedData ::= { iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) pkcs7(7) 6 }`
/// (RFC 5652 Section 8).
pub const ID_ENCRYPTED_DATA: OID<'static> = oid!("1.2.840.113549.1.7.6");

/// `id-signingTime ::= { iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) pkcs9(9) 5 }`,
/// the signing-time attribute, a `Time` (RFC 5652 Section 11.3).
pub const ID_SIGNING_TIME: OID<'static> = oid!("1.2.840.113549.1.9.5");
/// `id-countersignature ::= { iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) pkcs9(9)
/// 6 }`, the countersignature attribute (RFC 5652 Section 11.4).
pub const ID_COUNTERSIGNATURE: OID<'static> = oid!("1.2.840.113549.1.9.6");
/// `id-aa-CMSAlgorithmProtection ::= { iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1)
/// pkcs9(9) 52 }`, the CMS algorithm protection attribute (RFC 6211 Section 2).
pub const ID_AA_CMS_ALGORITHM_PROTECTION: OID<'static> = oid!("1.2.840.113549.1.9.52");
/// `id-envelopedData ::= { iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) pkcs7(7) 3 }`
/// (RFC 5652 Section 6.1).
pub const ID_ENVELOPED_DATA: OID<'static> = oid!("1.2.840.113549.1.7.3");
/// `id-ori-kem ::= { iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) pkcs-9(9)
/// smime(16) id-ori(13) 3 }`, the `oriType` of a `KEMRecipientInfo` (RFC 9629 Section 3).
pub const ID_ORI_KEM: OID<'static> = oid!("1.2.840.113549.1.9.16.13.3");
/// `id-ct-authData ::= { iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) pkcs-9(9)
/// smime(16) ct(1) 2 }`, the authenticated-data content type (RFC 5652 Section 9.1).
pub const ID_CT_AUTH_DATA: OID<'static> = oid!("1.2.840.113549.1.9.16.1.2");
/// `id-ct-authEnvelopedData ::= { iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1)
/// pkcs-9(9) smime(16) ct(1) 23 }` (RFC 5083 Section 2.1).
pub const ID_CT_AUTH_ENVELOPED_DATA: OID<'static> = oid!("1.2.840.113549.1.9.16.1.23");
