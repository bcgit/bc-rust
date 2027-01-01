//! The object identifiers of RFC 9810, each checked arc by arc in `tests/cmp/cmp_oid_tests.rs`.
//! `id-PasswordBasedMac` is `crate::operator::mac::ID_PASSWORD_BASED_MAC`.

use crate::asn1::{OID, oid};

/// `id-DHBasedMac ::= { iso(1) member-body(2) usa(840) nt(113533) nsn(7) algorithms(66) 30 }`
/// (RFC 9810 Section 5.1.3.2).
pub const ID_DH_BASED_MAC: OID<'static> = oid!("1.2.840.113533.7.66.30");

/// `id-KemBasedMac ::= { iso(1) member-body(2) usa(840) nt(113533) nsn(7) algorithms(66) 16 }`
/// (RFC 9810 Section 5.1.3.4).
pub const ID_KEM_BASED_MAC: OID<'static> = oid!("1.2.840.113533.7.66.16");

/// `id-it-caProtEncCert ::= { id-it 1 }`, with `id-it ::= { id-pkix 4 }` (RFC 9810 Section
/// 5.3.19.1). Its value is a `CMPCertificate`.
pub const ID_IT_CA_PROT_ENC_CERT: OID<'static> = oid!("1.3.6.1.5.5.7.4.1");
/// `id-it-signKeyPairTypes ::= { id-it 2 }` (Section 5.3.19.2).
pub const ID_IT_SIGN_KEY_PAIR_TYPES: OID<'static> = oid!("1.3.6.1.5.5.7.4.2");
/// `id-it-encKeyPairTypes ::= { id-it 3 }` (Section 5.3.19.3).
pub const ID_IT_ENC_KEY_PAIR_TYPES: OID<'static> = oid!("1.3.6.1.5.5.7.4.3");
/// `id-it-preferredSymmAlg ::= { id-it 4 }` (Section 5.3.19.4).
pub const ID_IT_PREFERRED_SYMM_ALG: OID<'static> = oid!("1.3.6.1.5.5.7.4.4");
/// `id-it-caKeyUpdateInfo ::= { id-it 5 }` (Section 5.3.19.5), deprecated with `cmp2021`.
pub const ID_IT_CA_KEY_UPDATE_INFO: OID<'static> = oid!("1.3.6.1.5.5.7.4.5");
/// `id-it-currentCRL ::= { id-it 6 }` (Section 5.3.19.6).
pub const ID_IT_CURRENT_CRL: OID<'static> = oid!("1.3.6.1.5.5.7.4.6");
/// `id-it-unsupportedOIDs ::= { id-it 7 }` (Section 5.3.19.7).
pub const ID_IT_UNSUPPORTED_OIDS: OID<'static> = oid!("1.3.6.1.5.5.7.4.7");
/// `id-it-keyPairParamReq ::= { id-it 10 }` (Section 5.3.19.8).
pub const ID_IT_KEY_PAIR_PARAM_REQ: OID<'static> = oid!("1.3.6.1.5.5.7.4.10");
/// `id-it-keyPairParamRep ::= { id-it 11 }` (Section 5.3.19.8).
pub const ID_IT_KEY_PAIR_PARAM_REP: OID<'static> = oid!("1.3.6.1.5.5.7.4.11");
/// `id-it-revPassphrase ::= { id-it 12 }` (Section 5.3.19.9).
pub const ID_IT_REV_PASSPHRASE: OID<'static> = oid!("1.3.6.1.5.5.7.4.12");
/// `id-it-implicitConfirm ::= { id-it 13 }` (Section 5.1.1.1). Its value is `NULL`.
pub const ID_IT_IMPLICIT_CONFIRM: OID<'static> = oid!("1.3.6.1.5.5.7.4.13");
/// `id-it-confirmWaitTime ::= { id-it 14 }` (Section 5.1.1.2). Its value is a
/// `GeneralizedTime`.
pub const ID_IT_CONFIRM_WAIT_TIME: OID<'static> = oid!("1.3.6.1.5.5.7.4.14");
/// `id-it-origPKIMessage ::= { id-it 15 }` (Section 5.1.1.3). Its value is `PKIMessages`.
pub const ID_IT_ORIG_PKI_MESSAGE: OID<'static> = oid!("1.3.6.1.5.5.7.4.15");
/// `id-it-suppLangTags ::= { id-it 16 }` (Section 5.3.19.13).
pub const ID_IT_SUPP_LANG_TAGS: OID<'static> = oid!("1.3.6.1.5.5.7.4.16");
/// `id-it-caCerts ::= { id-it 17 }` (Section 5.3.19.14).
pub const ID_IT_CA_CERTS: OID<'static> = oid!("1.3.6.1.5.5.7.4.17");
/// `id-it-rootCaKeyUpdate ::= { id-it 18 }` (Section 5.3.19.15).
pub const ID_IT_ROOT_CA_KEY_UPDATE: OID<'static> = oid!("1.3.6.1.5.5.7.4.18");
/// `id-it-certReqTemplate ::= { id-it 19 }` (Section 5.3.19.16).
pub const ID_IT_CERT_REQ_TEMPLATE: OID<'static> = oid!("1.3.6.1.5.5.7.4.19");
/// `id-it-rootCaCert ::= { id-it 20 }` (Section 5.3.19.15).
pub const ID_IT_ROOT_CA_CERT: OID<'static> = oid!("1.3.6.1.5.5.7.4.20");
/// `id-it-certProfile ::= { id-it 21 }` (Section 5.1.1.4).
pub const ID_IT_CERT_PROFILE: OID<'static> = oid!("1.3.6.1.5.5.7.4.21");
/// `id-it-crlStatusList ::= { id-it 22 }` (Section 5.3.19.17).
pub const ID_IT_CRL_STATUS_LIST: OID<'static> = oid!("1.3.6.1.5.5.7.4.22");
/// `id-it-crls ::= { id-it 23 }` (Section 5.3.19.17).
pub const ID_IT_CRLS: OID<'static> = oid!("1.3.6.1.5.5.7.4.23");
/// `id-it-KemCiphertextInfo ::= { id-it 24 }` (Section 5.1.1.5).
pub const ID_IT_KEM_CIPHERTEXT_INFO: OID<'static> = oid!("1.3.6.1.5.5.7.4.24");

/// `id-kp-cmKGA ::= { id-kp 32 }` (RFC 9810 Section 4.5): the extended key usage of a key
/// generation authority.
pub const ID_KP_CM_KGA: OID<'static> = oid!("1.3.6.1.5.5.7.3.32");
