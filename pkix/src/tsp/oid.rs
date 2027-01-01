//! The object identifiers of RFC 3161, RFC 2634 and RFC 5035 this module names, each checked
//! arc by arc in `tests/tsp/tsp_oid_tests.rs`. `id-kp-timeStamping` is
//! [`x509::oid::ID_KP_TIME_STAMPING`](crate::x509::oid::ID_KP_TIME_STAMPING).

use crate::asn1::{OID, oid};

/// `id-ct-TSTInfo ::= { iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) pkcs-9(9)
/// smime(16) ct(1) 4 }`, the content type of a time-stamp token (RFC 3161 Section 2.4.2).
pub const ID_CT_TST_INFO: OID<'static> = oid!("1.2.840.113549.1.9.16.1.4");

/// `id-aa-signingCertificate ::= { iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1)
/// pkcs9(9) smime(16) id-aa(2) 12 }` (RFC 2634 Section 5.4).
pub const ID_AA_SIGNING_CERTIFICATE: OID<'static> = oid!("1.2.840.113549.1.9.16.2.12");

/// `id-aa-signingCertificateV2 ::= { iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1)
/// pkcs9(9) smime(16) id-aa(2) 47 }` (RFC 5035 Section 3).
pub const ID_AA_SIGNING_CERTIFICATE_V2: OID<'static> = oid!("1.2.840.113549.1.9.16.2.47");
