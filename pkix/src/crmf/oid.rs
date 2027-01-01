//! The object identifiers of RFC 4211 and the registration controls RFC 9810 adds, each
//! checked arc by arc in `tests/cmp/crmf_oid_tests.rs`.

use crate::asn1::{OID, oid};

/// `id-regCtrl-regToken ::= { id-pkip 1 1 }`, with `id-pkip ::= { iso(1)
/// identified-organization(3) dod(6) internet(1) security(5) mechanisms(5) pkix(7) 5 }`
/// (RFC 4211 Section 6.1). Its value is a `UTF8String`.
pub const ID_REG_CTRL_REG_TOKEN: OID<'static> = oid!("1.3.6.1.5.5.7.5.1.1");

/// `id-regCtrl-authenticator ::= { id-regCtrl 2 }` (RFC 4211 Section 6.2). Its value is a
/// `UTF8String`.
pub const ID_REG_CTRL_AUTHENTICATOR: OID<'static> = oid!("1.3.6.1.5.5.7.5.1.2");

/// `id-regCtrl-pkiPublicationInfo ::= { id-regCtrl 3 }` (RFC 4211 Section 6.3).
pub const ID_REG_CTRL_PKI_PUBLICATION_INFO: OID<'static> = oid!("1.3.6.1.5.5.7.5.1.3");

/// `id-regCtrl-pkiArchiveOptions ::= { id-regCtrl 4 }` (RFC 4211 Section 6.4).
pub const ID_REG_CTRL_PKI_ARCHIVE_OPTIONS: OID<'static> = oid!("1.3.6.1.5.5.7.5.1.4");

/// `id-regCtrl-oldCertID ::= { id-regCtrl 5 }` (RFC 4211 Section 6.5).
pub const ID_REG_CTRL_OLD_CERT_ID: OID<'static> = oid!("1.3.6.1.5.5.7.5.1.5");

/// `id-regCtrl-protocolEncrKey ::= { id-regCtrl 6 }` (RFC 4211 Section 6.6).
pub const ID_REG_CTRL_PROTOCOL_ENCR_KEY: OID<'static> = oid!("1.3.6.1.5.5.7.5.1.6");

/// `id-regCtrl-altCertTemplate ::= { id-regCtrl 7 }` (RFC 9810 Section 5.2.1).
pub const ID_REG_CTRL_ALT_CERT_TEMPLATE: OID<'static> = oid!("1.3.6.1.5.5.7.5.1.7");

/// `id-regCtrl-algId ::= { id-regCtrl 11 }` (RFC 9810 Section 5.3.19.16). Its value is an
/// `AlgorithmIdentifier`.
pub const ID_REG_CTRL_ALG_ID: OID<'static> = oid!("1.3.6.1.5.5.7.5.1.11");

/// `id-regCtrl-rsaKeyLen ::= { id-regCtrl 12 }` (RFC 9810 Section 5.3.19.16). Its value is an
/// `INTEGER (1..MAX)`.
pub const ID_REG_CTRL_RSA_KEY_LEN: OID<'static> = oid!("1.3.6.1.5.5.7.5.1.12");

/// `id-regInfo-utf8Pairs ::= { id-pkip 2 1 }` (RFC 4211 Section 7.1). Its value is a
/// `UTF8String`.
pub const ID_REG_INFO_UTF8_PAIRS: OID<'static> = oid!("1.3.6.1.5.5.7.5.2.1");

/// `id-regInfo-certReq ::= { id-regInfo 2 }` (RFC 4211 Section 7.2). Its value is a
/// `CertRequest`.
pub const ID_REG_INFO_CERT_REQ: OID<'static> = oid!("1.3.6.1.5.5.7.5.2.2");

/// `id-ct-encKeyWithID ::= { iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) pkcs9(9)
/// smime(16) ct(1) 21 }` (RFC 4211 Section 4.2.1), the content type of an encrypted private
/// key with its identifier.
pub const ID_CT_ENC_KEY_WITH_ID: OID<'static> = oid!("1.2.840.113549.1.9.16.1.21");
