//! The object identifiers of RFC 7292 and the two PKCS #9 attributes it uses.

use crate::asn1::{OID, oid};

/// `keyBag`: `{bagtypes 1}`, with `bagtypes ::= {pkcs-12 10 1}` (RFC 7292 Appendix D).
pub const ID_KEY_BAG: OID<'static> = oid!("1.2.840.113549.1.12.10.1.1");
/// `pkcs8ShroudedKeyBag`: `{bagtypes 2}`.
pub const ID_PKCS8_SHROUDED_KEY_BAG: OID<'static> = oid!("1.2.840.113549.1.12.10.1.2");
/// `certBag`: `{bagtypes 3}`.
pub const ID_CERT_BAG: OID<'static> = oid!("1.2.840.113549.1.12.10.1.3");
/// `crlBag`: `{bagtypes 4}`.
pub const ID_CRL_BAG: OID<'static> = oid!("1.2.840.113549.1.12.10.1.4");
/// `secretBag`: `{bagtypes 5}`.
pub const ID_SECRET_BAG: OID<'static> = oid!("1.2.840.113549.1.12.10.1.5");
/// `safeContentsBag`: `{bagtypes 6}`.
pub const ID_SAFE_CONTENTS_BAG: OID<'static> = oid!("1.2.840.113549.1.12.10.1.6");

/// `x509Certificate`: `{certTypes 1}`, with `certTypes ::= {pkcs-9 22}` (RFC 2985).
pub const ID_X509_CERTIFICATE: OID<'static> = oid!("1.2.840.113549.1.9.22.1");
/// `x509CRL`: `{crlTypes 1}`, with `crlTypes ::= {pkcs-9 23}` (RFC 2985).
pub const ID_X509_CRL: OID<'static> = oid!("1.2.840.113549.1.9.23.1");

/// `pkcs-9-at-friendlyName ::= {pkcs-9 20}` (RFC 2985).
pub const ID_FRIENDLY_NAME: OID<'static> = oid!("1.2.840.113549.1.9.20");
/// `pkcs-9-at-localKeyId ::= {pkcs-9 21}` (RFC 2985).
pub const ID_LOCAL_KEY_ID: OID<'static> = oid!("1.2.840.113549.1.9.21");
/// Oracle's trusted-key-usage attribute, by which the JDK's PKCS #12 key store knows a
/// certificate bag as a trusted certificate: Bouncy Castle Java's
/// `MiscObjectIdentifiers.id_oracle_pkcs12_trusted_key_usage`.
pub const ID_ORACLE_TRUSTED_KEY_USAGE: OID<'static> = oid!("2.16.840.1.113894.746875.1.1");

/// `pbeWithSHAAnd3-KeyTripleDES-CBC ::= {pkcs-12PbeIds 3}`, with `pkcs-12PbeIds ::=
/// {pkcs-12 1}` (RFC 7292 Appendix C).
pub const ID_PBE_WITH_SHA_AND_3_KEY_TRIPLE_DES_CBC: OID<'static> = oid!("1.2.840.113549.1.12.1.3");
