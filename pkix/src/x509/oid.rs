//! The object identifiers this module names: RFC 5280's extension arcs, its extensions (Sections
//! 4.2, 5.2 and 5.3) and naming attributes (Appendix A.1); the signature algorithms of RFC 5758 (ECDSA
//! with SHA-2), RFC 9881 (ML-DSA), RFC 9909 (SLH-DSA), RFC 9802 (HSS/LMS), RFC 10073 (Composite ML-DSA) and RFC 4055 (RSASSA-PKCS1-v1_5 with SHA-2, RSASSA-PSS and the
//! RSA public key) and RFC 8692 (RSASSA-PSS with SHAKE); and the EC public key and named curves of RFC 5480,
//! RFC 5639 and SEC 2.
//!
//! Each is written in its dotted form through the `asn1` module's `oid!`, which checks the form
//! at compile time; `tests/x509/x509_oid_tests.rs` checks the DER contents of each against the arcs the
//! specifications give.

use crate::asn1::{OID, oid};

/// `id-ce`, the arc of the standard certificate extensions: `{ joint-iso-ccitt(2) ds(5) 29 }`
/// (RFC 5280 Section 4.2.1).
pub const ID_CE: OID<'static> = oid!("2.5.29");

/// `id-ce-subjectKeyIdentifier ::= { id-ce 14 }` (RFC 5280 Section 4.2.1.2); its value is an
/// OCTET STRING, decoded on demand through [`Extension::value`](crate::x509::Extension::value).
pub const ID_CE_SUBJECT_KEY_IDENTIFIER: OID<'static> = oid!("2.5.29.14");

/// `id-ce-keyUsage ::= { id-ce 15 }` (RFC 5280 Section 4.2.1.3).
pub const ID_CE_KEY_USAGE: OID<'static> = oid!("2.5.29.15");

/// `id-ce-basicConstraints ::= { id-ce 19 }` (RFC 5280 Section 4.2.1.9).
pub const ID_CE_BASIC_CONSTRAINTS: OID<'static> = oid!("2.5.29.19");

/// `id-at`, the arc of the standard naming attributes: `{ joint-iso-ccitt(2) ds(5) 4 }`
/// (RFC 5280 Appendix A.1).
pub const ID_AT: OID<'static> = oid!("2.5.4");

/// `id-at-name ::= { id-at 41 }`, an X520name.
pub const ID_AT_NAME: OID<'static> = oid!("2.5.4.41");
/// `id-at-surname ::= { id-at 4 }`, an X520name.
pub const ID_AT_SURNAME: OID<'static> = oid!("2.5.4.4");
/// `id-at-givenName ::= { id-at 42 }`, an X520name.
pub const ID_AT_GIVEN_NAME: OID<'static> = oid!("2.5.4.42");
/// `id-at-initials ::= { id-at 43 }`, an X520name.
pub const ID_AT_INITIALS: OID<'static> = oid!("2.5.4.43");
/// `id-at-generationQualifier ::= { id-at 44 }`, an X520name.
pub const ID_AT_GENERATION_QUALIFIER: OID<'static> = oid!("2.5.4.44");
/// `id-at-commonName ::= { id-at 3 }`, an X520CommonName.
pub const ID_AT_COMMON_NAME: OID<'static> = oid!("2.5.4.3");
/// `id-at-localityName ::= { id-at 7 }`, an X520LocalityName.
pub const ID_AT_LOCALITY_NAME: OID<'static> = oid!("2.5.4.7");
/// `id-at-stateOrProvinceName ::= { id-at 8 }`, an X520StateOrProvinceName.
pub const ID_AT_STATE_OR_PROVINCE_NAME: OID<'static> = oid!("2.5.4.8");
/// `id-at-organizationName ::= { id-at 10 }`, an X520OrganizationName.
pub const ID_AT_ORGANIZATION_NAME: OID<'static> = oid!("2.5.4.10");
/// `id-at-organizationalUnitName ::= { id-at 11 }`, an X520OrganizationalUnitName.
pub const ID_AT_ORGANIZATIONAL_UNIT_NAME: OID<'static> = oid!("2.5.4.11");
/// `id-at-title ::= { id-at 12 }`, an X520Title.
pub const ID_AT_TITLE: OID<'static> = oid!("2.5.4.12");
/// `id-at-dnQualifier ::= { id-at 46 }`, a PrintableString.
pub const ID_AT_DN_QUALIFIER: OID<'static> = oid!("2.5.4.46");
/// `id-at-countryName ::= { id-at 6 }`, a `PrintableString (SIZE (2))`.
pub const ID_AT_COUNTRY_NAME: OID<'static> = oid!("2.5.4.6");
/// `id-at-serialNumber ::= { id-at 5 }`, a PrintableString.
pub const ID_AT_SERIAL_NUMBER: OID<'static> = oid!("2.5.4.5");
/// `id-at-pseudonym ::= { id-at 65 }`, an X520Pseudonym.
pub const ID_AT_PSEUDONYM: OID<'static> = oid!("2.5.4.65");

/// `id-domainComponent ::= { 0 9 2342 19200300 100 1 25 }`, an IA5String (RFC 5280 Appendix
/// A.1, from RFC 4519).
pub const ID_DOMAIN_COMPONENT: OID<'static> = oid!("0.9.2342.19200300.100.1.25");

/// `id-emailAddress ::= { pkcs-9 1 }` with `pkcs-9 ::= { iso(1) member-body(2) us(840)
/// rsadsi(113549) pkcs(1) 9 }`, an IA5String; a legacy attribute (RFC 5280 Section 4.1.2.6).
pub const ID_EMAIL_ADDRESS: OID<'static> = oid!("1.2.840.113549.1.9.1");

/// `ecdsa-with-SHA224 ::= { iso(1) member-body(2) us(840) ansi-X9-62(10045) signatures(4)
/// ecdsa-with-SHA2(3) 1 }` (RFC 5758 Section 3.2); parameters absent.
pub const ECDSA_WITH_SHA224: OID<'static> = oid!("1.2.840.10045.4.3.1");
/// `ecdsa-with-SHA256 ::= { .. ecdsa-with-SHA2(3) 2 }` (RFC 5758 Section 3.2).
pub const ECDSA_WITH_SHA256: OID<'static> = oid!("1.2.840.10045.4.3.2");
/// `ecdsa-with-SHA384 ::= { .. ecdsa-with-SHA2(3) 3 }` (RFC 5758 Section 3.2).
pub const ECDSA_WITH_SHA384: OID<'static> = oid!("1.2.840.10045.4.3.3");
/// `ecdsa-with-SHA512 ::= { .. ecdsa-with-SHA2(3) 4 }` (RFC 5758 Section 3.2).
pub const ECDSA_WITH_SHA512: OID<'static> = oid!("1.2.840.10045.4.3.4");

/// `id-ml-dsa-44 ::= { joint-iso-itu-t(2) country(16) us(840) organization(1) gov(101)
/// csor(3) nistAlgorithm(4) sigAlgs(3) id-ml-dsa-44(17) }` (RFC 9881 Section 2); parameters
/// absent. The same identifier names the public key (Section 4).
pub const ID_ML_DSA_44: OID<'static> = oid!("2.16.840.1.101.3.4.3.17");
/// `id-ml-dsa-65 ::= { .. sigAlgs(3) id-ml-dsa-65(18) }` (RFC 9881 Section 2).
pub const ID_ML_DSA_65: OID<'static> = oid!("2.16.840.1.101.3.4.3.18");
/// `id-ml-dsa-87 ::= { .. sigAlgs(3) id-ml-dsa-87(19) }` (RFC 9881 Section 2).
pub const ID_ML_DSA_87: OID<'static> = oid!("2.16.840.1.101.3.4.3.19");

/// `id-alg-hss-lms-hashsig ::= { iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) pkcs9(9)
/// smime(16) alg(3) 17 }` (RFC 9802 Section 4.1); parameters absent. The same identifier names
/// the public key and the signature (Section 7).
pub const ID_ALG_HSS_LMS_HASHSIG: OID<'static> = oid!("1.2.840.113549.1.9.16.3.17");

/// `id-slh-dsa-sha2-128s ::= { sigAlgs 20 }`, with `sigAlgs ::= { nistAlgorithms 3 }` and
/// `nistAlgorithms ::= { joint-iso-itu-t(2) country(16) us(840) organization(1) gov(101)
/// csor(3) 4 }` (RFC 9909 Section 3); parameters absent. The same identifier names the
/// public key, the private key and the signature.
pub const ID_SLH_DSA_SHA2_128S: OID<'static> = oid!("2.16.840.1.101.3.4.3.20");
/// `id-slh-dsa-sha2-128f ::= { sigAlgs 21 }` (RFC 9909 Section 3).
pub const ID_SLH_DSA_SHA2_128F: OID<'static> = oid!("2.16.840.1.101.3.4.3.21");
/// `id-slh-dsa-sha2-192s ::= { sigAlgs 22 }` (RFC 9909 Section 3).
pub const ID_SLH_DSA_SHA2_192S: OID<'static> = oid!("2.16.840.1.101.3.4.3.22");
/// `id-slh-dsa-sha2-192f ::= { sigAlgs 23 }` (RFC 9909 Section 3).
pub const ID_SLH_DSA_SHA2_192F: OID<'static> = oid!("2.16.840.1.101.3.4.3.23");
/// `id-slh-dsa-sha2-256s ::= { sigAlgs 24 }` (RFC 9909 Section 3).
pub const ID_SLH_DSA_SHA2_256S: OID<'static> = oid!("2.16.840.1.101.3.4.3.24");
/// `id-slh-dsa-sha2-256f ::= { sigAlgs 25 }` (RFC 9909 Section 3).
pub const ID_SLH_DSA_SHA2_256F: OID<'static> = oid!("2.16.840.1.101.3.4.3.25");
/// `id-slh-dsa-shake-128s ::= { sigAlgs 26 }` (RFC 9909 Section 3).
pub const ID_SLH_DSA_SHAKE_128S: OID<'static> = oid!("2.16.840.1.101.3.4.3.26");
/// `id-slh-dsa-shake-128f ::= { sigAlgs 27 }` (RFC 9909 Section 3).
pub const ID_SLH_DSA_SHAKE_128F: OID<'static> = oid!("2.16.840.1.101.3.4.3.27");
/// `id-slh-dsa-shake-192s ::= { sigAlgs 28 }` (RFC 9909 Section 3).
pub const ID_SLH_DSA_SHAKE_192S: OID<'static> = oid!("2.16.840.1.101.3.4.3.28");
/// `id-slh-dsa-shake-192f ::= { sigAlgs 29 }` (RFC 9909 Section 3).
pub const ID_SLH_DSA_SHAKE_192F: OID<'static> = oid!("2.16.840.1.101.3.4.3.29");
/// `id-slh-dsa-shake-256s ::= { sigAlgs 30 }` (RFC 9909 Section 3).
pub const ID_SLH_DSA_SHAKE_256S: OID<'static> = oid!("2.16.840.1.101.3.4.3.30");
/// `id-slh-dsa-shake-256f ::= { sigAlgs 31 }` (RFC 9909 Section 3).
pub const ID_SLH_DSA_SHAKE_256F: OID<'static> = oid!("2.16.840.1.101.3.4.3.31");

/// `id-MLDSA44-RSA2048-PSS-SHA256 ::= { iso(1) identified-organization(3) dod(6) internet(1)
/// security(5) mechanisms(5) pkix(7) alg(6) 37 }` and the 17 after it, the Composite ML-DSA
/// algorithms (RFC 10073 Section 6, RFC 10082 Section 2); parameters absent. Each identifier
/// names both the public key and the signature algorithm.
pub const ID_MLDSA44_RSA2048_PSS_SHA256: OID<'static> = oid!("1.3.6.1.5.5.7.6.37");
/// `id-MLDSA44-RSA2048-PKCS15-SHA256 ::= { .. alg(6) 38 }` (RFC 10073 Section 6).
pub const ID_MLDSA44_RSA2048_PKCS15_SHA256: OID<'static> = oid!("1.3.6.1.5.5.7.6.38");
/// `id-MLDSA44-Ed25519-SHA512 ::= { .. alg(6) 39 }` (RFC 10073 Section 6).
pub const ID_MLDSA44_ED25519_SHA512: OID<'static> = oid!("1.3.6.1.5.5.7.6.39");
/// `id-MLDSA44-ECDSA-P256-SHA256 ::= { .. alg(6) 40 }` (RFC 10073 Section 6).
pub const ID_MLDSA44_ECDSA_P256_SHA256: OID<'static> = oid!("1.3.6.1.5.5.7.6.40");
/// `id-MLDSA65-RSA3072-PSS-SHA512 ::= { .. alg(6) 41 }` (RFC 10073 Section 6).
pub const ID_MLDSA65_RSA3072_PSS_SHA512: OID<'static> = oid!("1.3.6.1.5.5.7.6.41");
/// `id-MLDSA65-RSA3072-PKCS15-SHA512 ::= { .. alg(6) 42 }` (RFC 10073 Section 6).
pub const ID_MLDSA65_RSA3072_PKCS15_SHA512: OID<'static> = oid!("1.3.6.1.5.5.7.6.42");
/// `id-MLDSA65-RSA4096-PSS-SHA512 ::= { .. alg(6) 43 }` (RFC 10073 Section 6).
pub const ID_MLDSA65_RSA4096_PSS_SHA512: OID<'static> = oid!("1.3.6.1.5.5.7.6.43");
/// `id-MLDSA65-RSA4096-PKCS15-SHA512 ::= { .. alg(6) 44 }` (RFC 10073 Section 6).
pub const ID_MLDSA65_RSA4096_PKCS15_SHA512: OID<'static> = oid!("1.3.6.1.5.5.7.6.44");
/// `id-MLDSA65-ECDSA-P256-SHA512 ::= { .. alg(6) 45 }` (RFC 10073 Section 6).
pub const ID_MLDSA65_ECDSA_P256_SHA512: OID<'static> = oid!("1.3.6.1.5.5.7.6.45");
/// `id-MLDSA65-ECDSA-P384-SHA512 ::= { .. alg(6) 46 }` (RFC 10073 Section 6).
pub const ID_MLDSA65_ECDSA_P384_SHA512: OID<'static> = oid!("1.3.6.1.5.5.7.6.46");
/// `id-MLDSA65-ECDSA-brainpoolP256r1-SHA512 ::= { .. alg(6) 47 }` (RFC 10073 Section 6).
pub const ID_MLDSA65_ECDSA_BRAINPOOLP256R1_SHA512: OID<'static> = oid!("1.3.6.1.5.5.7.6.47");
/// `id-MLDSA65-Ed25519-SHA512 ::= { .. alg(6) 48 }` (RFC 10073 Section 6).
pub const ID_MLDSA65_ED25519_SHA512: OID<'static> = oid!("1.3.6.1.5.5.7.6.48");
/// `id-MLDSA87-ECDSA-P384-SHA512 ::= { .. alg(6) 49 }` (RFC 10073 Section 6).
pub const ID_MLDSA87_ECDSA_P384_SHA512: OID<'static> = oid!("1.3.6.1.5.5.7.6.49");
/// `id-MLDSA87-ECDSA-brainpoolP384r1-SHA512 ::= { .. alg(6) 50 }` (RFC 10073 Section 6).
pub const ID_MLDSA87_ECDSA_BRAINPOOLP384R1_SHA512: OID<'static> = oid!("1.3.6.1.5.5.7.6.50");
/// `id-MLDSA87-Ed448-SHAKE256 ::= { .. alg(6) 51 }` (RFC 10073 Section 6).
pub const ID_MLDSA87_ED448_SHAKE256: OID<'static> = oid!("1.3.6.1.5.5.7.6.51");
/// `id-MLDSA87-RSA3072-PSS-SHA512 ::= { .. alg(6) 52 }` (RFC 10073 Section 6).
pub const ID_MLDSA87_RSA3072_PSS_SHA512: OID<'static> = oid!("1.3.6.1.5.5.7.6.52");
/// `id-MLDSA87-RSA4096-PSS-SHA512 ::= { .. alg(6) 53 }` (RFC 10073 Section 6).
pub const ID_MLDSA87_RSA4096_PSS_SHA512: OID<'static> = oid!("1.3.6.1.5.5.7.6.53");
/// `id-MLDSA87-ECDSA-P521-SHA512 ::= { .. alg(6) 54 }` (RFC 10073 Section 6).
pub const ID_MLDSA87_ECDSA_P521_SHA512: OID<'static> = oid!("1.3.6.1.5.5.7.6.54");

/// `rsaEncryption ::= { pkcs-1 1 }`, with `pkcs-1 ::= { iso(1) member-body(2) us(840)
/// rsadsi(113549) pkcs(1) 1 }`: the RSA public key, whose "parameters field MUST contain NULL"
/// (RFC 4055 Section 1.2).
pub const RSA_ENCRYPTION: OID<'static> = oid!("1.2.840.113549.1.1.1");
/// `sha-1WithRSAEncryption ::= { pkcs-1 5 }` (RFC 3279 Section 2.2.1); parameters NULL. For
/// verifying what was signed when SHA-1 was in use: nothing here signs with it.
pub const SHA1_WITH_RSA_ENCRYPTION: OID<'static> = oid!("1.2.840.113549.1.1.5");
/// `sha224WithRSAEncryption ::= { pkcs-1 14 }` (RFC 4055 Section 5); parameters NULL.
pub const SHA224_WITH_RSA_ENCRYPTION: OID<'static> = oid!("1.2.840.113549.1.1.14");
/// `sha256WithRSAEncryption ::= { pkcs-1 11 }` (RFC 4055 Section 5).
pub const SHA256_WITH_RSA_ENCRYPTION: OID<'static> = oid!("1.2.840.113549.1.1.11");
/// `sha384WithRSAEncryption ::= { pkcs-1 12 }` (RFC 4055 Section 5).
pub const SHA384_WITH_RSA_ENCRYPTION: OID<'static> = oid!("1.2.840.113549.1.1.12");
/// `sha512WithRSAEncryption ::= { pkcs-1 13 }` (RFC 4055 Section 5).
pub const SHA512_WITH_RSA_ENCRYPTION: OID<'static> = oid!("1.2.840.113549.1.1.13");

/// `id-mgf1 ::= { pkcs-1 8 }` (RFC 4055 Section 2.2), whose parameters identify MGF1's hash.
pub const ID_MGF1: OID<'static> = oid!("1.2.840.113549.1.1.8");
/// `id-RSASSA-PSS ::= { pkcs-1 10 }` (RFC 4055 Section 3.1), whose parameters are
/// `RSASSA-PSS-params`: as a signature algorithm they "MUST be present".
pub const ID_RSASSA_PSS: OID<'static> = oid!("1.2.840.113549.1.1.10");
/// `id-RSASSA-PSS-SHAKE128 ::= { iso(1) identified-organization(3) dod(6) internet(1)
/// security(5) mechanisms(5) pkix(7) algorithms(6) 30 }` (RFC 8692 Section 3); parameters
/// absent.
pub const ID_RSASSA_PSS_SHAKE128: OID<'static> = oid!("1.3.6.1.5.5.7.6.30");
/// `id-RSASSA-PSS-SHAKE256 ::= { .. algorithms(6) 31 }` (RFC 8692 Section 3).
pub const ID_RSASSA_PSS_SHAKE256: OID<'static> = oid!("1.3.6.1.5.5.7.6.31");

/// `id-ecPublicKey ::= { iso(1) member-body(2) us(840) ansi-X9-62(10045) keyType(2) 1 }`
/// (RFC 5480 Section 2.1.1), whose parameters are the `namedCurve` identifier.
pub const ID_EC_PUBLIC_KEY: OID<'static> = oid!("1.2.840.10045.2.1");
/// `secp256r1 ::= { iso(1) member-body(2) us(840) ansi-X9-62(10045) curves(3) prime(1) 7 }`
/// (RFC 5480 Section 2.1.1.1), P-256.
pub const SECP256R1: OID<'static> = oid!("1.2.840.10045.3.1.7");
/// `secp384r1 ::= { iso(1) identified-organization(3) certicom(132) curve(0) 34 }` (RFC 5480
/// Section 2.1.1.1), P-384.
pub const SECP384R1: OID<'static> = oid!("1.3.132.0.34");
/// `secp521r1 ::= { iso(1) identified-organization(3) certicom(132) curve(0) 35 }` (RFC 5480
/// Section 2.1.1.1), P-521.
pub const SECP521R1: OID<'static> = oid!("1.3.132.0.35");
/// `secp256k1 ::= { ellipticCurve 10 }` under `{ iso(1) identified-organization(3)
/// certicom(132) curve(0) }` (SEC 2 v2 Appendix A.2.1).
pub const SECP256K1: OID<'static> = oid!("1.3.132.0.10");
/// `brainpoolP256r1 ::= { versionOne 7 }` under `{ iso(1) identified-organization(3)
/// teletrust(36) algorithm(3) signature-algorithm(3) ecSign(2) 8 } ellipticCurve(1)
/// versionOne(1)` (RFC 5639 Section 4.1).
pub const BRAINPOOL_P256R1: OID<'static> = oid!("1.3.36.3.3.2.8.1.1.7");
/// `brainpoolP384r1 ::= { versionOne 11 }` (RFC 5639 Section 4.1).
pub const BRAINPOOL_P384R1: OID<'static> = oid!("1.3.36.3.3.2.8.1.1.11");
/// `brainpoolP512r1 ::= { versionOne 13 }` (RFC 5639 Section 4.1).
pub const BRAINPOOL_P512R1: OID<'static> = oid!("1.3.36.3.3.2.8.1.1.13");

/// The SM2 curve as an EC public key's `namedCurve`, `1.2.156.10197.1.301`. The arcs are
/// as OpenSSL 3.0 (`sm2`) and Bouncy Castle Java (`GMObjectIdentifiers.sm2p256v1`) have
/// them, not read from the standard that assigns them.
pub const SM2P256V1: OID<'static> = oid!("1.2.156.10197.1.301");
/// SM2 signatures over SM3, `1.2.156.10197.1.501`, with absent parameters: what RFC 8998
/// Section 3.3.3 calls a CA signature of "sm2sig_sm3". The arcs and the absent parameters
/// are as OpenSSL 3.0 (`SM2-with-SM3`) and Bouncy Castle Java
/// (`GMObjectIdentifiers.sm2sign_with_sm3`) have them.
pub const SM2_WITH_SM3: OID<'static> = oid!("1.2.156.10197.1.501");

/// `id-ce-cRLNumber ::= { id-ce 20 }` (RFC 5280 Section 5.2.3).
pub const ID_CE_CRL_NUMBER: OID<'static> = oid!("2.5.29.20");
/// `id-ce-cRLReasons ::= { id-ce 21 }` (RFC 5280 Section 5.3.1), a CRL entry extension.
pub const ID_CE_CRL_REASONS: OID<'static> = oid!("2.5.29.21");
/// `id-ce-issuingDistributionPoint ::= { id-ce 28 }` (RFC 5280 Section 5.2.5), a CRL
/// extension.
pub const ID_CE_ISSUING_DISTRIBUTION_POINT: OID<'static> = oid!("2.5.29.28");
/// `id-ce-cRLDistributionPoints ::= { id-ce 31 }` (RFC 5280 Section 4.2.1.13).
pub const ID_CE_CRL_DISTRIBUTION_POINTS: OID<'static> = oid!("2.5.29.31");
/// `id-ce-extKeyUsage ::= { id-ce 37 }` (RFC 5280 Section 4.2.1.12).
pub const ID_CE_EXT_KEY_USAGE: OID<'static> = oid!("2.5.29.37");
/// `anyExtendedKeyUsage ::= { id-ce-extKeyUsage 0 }` (RFC 5280 Section 4.2.1.12).
pub const ANY_EXTENDED_KEY_USAGE: OID<'static> = oid!("2.5.29.37.0");
/// `id-kp-serverAuth ::= { id-kp 1 }`: TLS WWW server authentication.
pub const ID_KP_SERVER_AUTH: OID<'static> = oid!("1.3.6.1.5.5.7.3.1");
/// `id-kp-clientAuth ::= { id-kp 2 }`: TLS WWW client authentication.
pub const ID_KP_CLIENT_AUTH: OID<'static> = oid!("1.3.6.1.5.5.7.3.2");
/// `id-kp-codeSigning ::= { id-kp 3 }`: signing of downloadable executable code.
pub const ID_KP_CODE_SIGNING: OID<'static> = oid!("1.3.6.1.5.5.7.3.3");
/// `id-kp-emailProtection ::= { id-kp 4 }`: email protection.
pub const ID_KP_EMAIL_PROTECTION: OID<'static> = oid!("1.3.6.1.5.5.7.3.4");
/// `id-kp-timeStamping ::= { id-kp 8 }`: binding the hash of an object to a time.
pub const ID_KP_TIME_STAMPING: OID<'static> = oid!("1.3.6.1.5.5.7.3.8");
/// `id-kp-OCSPSigning ::= { id-kp 9 }`: signing OCSP responses.
pub const ID_KP_OCSP_SIGNING: OID<'static> = oid!("1.3.6.1.5.5.7.3.9");
/// `id-RSAES-OAEP ::= { pkcs-1 7 }` (RFC 4055 Section 4.1).
pub const ID_RSAES_OAEP: OID<'static> = oid!("1.2.840.113549.1.1.7");
/// `id-pSpecified ::= { pkcs-1 9 }` (RFC 4055 Section 4.1), the source of RSAES-OAEP's P.
pub const ID_P_SPECIFIED: OID<'static> = oid!("1.2.840.113549.1.1.9");
/// `id-alg-ml-kem-512 ::= { joint-iso-ccitt(2) country(16) us(840) organization(1) gov(101)
/// csor(3) nistAlgorithm(4) kems(4) 1 }` (RFC 9935 Section 3); parameters absent, as for
/// the two below.
pub const ID_ALG_ML_KEM_512: OID<'static> = oid!("2.16.840.1.101.3.4.4.1");
/// `id-alg-ml-kem-768 ::= { .. kems(4) 2 }` (RFC 9935 Section 3).
pub const ID_ALG_ML_KEM_768: OID<'static> = oid!("2.16.840.1.101.3.4.4.2");
/// `id-alg-ml-kem-1024 ::= { .. kems(4) 3 }` (RFC 9935 Section 3).
pub const ID_ALG_ML_KEM_1024: OID<'static> = oid!("2.16.840.1.101.3.4.4.3");

/// `id-X25519 ::= { 1 3 101 110 }` (RFC 8410 Section 3), a key agreement key whose
/// identifier has no parameters, as for the one below.
pub const ID_X25519: OID<'static> = oid!("1.3.101.110");
/// `id-X448 ::= { 1 3 101 111 }` (RFC 8410 Section 3).
pub const ID_X448: OID<'static> = oid!("1.3.101.111");
/// `id-Ed25519 ::= { 1 3 101 112 }` (RFC 8410 Section 3): the public key, the private key
/// and the signature alike, with no parameters, as for the one below.
pub const ID_ED25519: OID<'static> = oid!("1.3.101.112");
/// `id-Ed448 ::= { 1 3 101 113 }` (RFC 8410 Section 3).
pub const ID_ED448: OID<'static> = oid!("1.3.101.113");

/// `id-ce-subjectDirectoryAttributes ::= { id-ce 9 }` (RFC 5280 Section 4.2.1.8).
pub const ID_CE_SUBJECT_DIRECTORY_ATTRIBUTES: OID<'static> = oid!("2.5.29.9");
/// `id-ce-subjectAltName ::= { id-ce 17 }` (RFC 5280 Section 4.2.1.6).
pub const ID_CE_SUBJECT_ALT_NAME: OID<'static> = oid!("2.5.29.17");
/// `id-ce-issuerAltName ::= { id-ce 18 }` (RFC 5280 Sections 4.2.1.7 and 5.2.2).
pub const ID_CE_ISSUER_ALT_NAME: OID<'static> = oid!("2.5.29.18");
/// `id-ce-deltaCRLIndicator ::= { id-ce 27 }` (RFC 5280 Section 5.2.4), a CRL extension.
pub const ID_CE_DELTA_CRL_INDICATOR: OID<'static> = oid!("2.5.29.27");
/// `id-ce-nameConstraints ::= { id-ce 30 }` (RFC 5280 Section 4.2.1.10).
pub const ID_CE_NAME_CONSTRAINTS: OID<'static> = oid!("2.5.29.30");
/// `id-ce-certificatePolicies ::= { id-ce 32 }` (RFC 5280 Section 4.2.1.4).
pub const ID_CE_CERTIFICATE_POLICIES: OID<'static> = oid!("2.5.29.32");
/// `anyPolicy ::= { id-ce-certificatePolicies 0 }` (RFC 5280 Section 4.2.1.4).
pub const ANY_POLICY: OID<'static> = oid!("2.5.29.32.0");
/// `id-ce-policyMappings ::= { id-ce 33 }` (RFC 5280 Section 4.2.1.5).
pub const ID_CE_POLICY_MAPPINGS: OID<'static> = oid!("2.5.29.33");
/// `id-ce-authorityKeyIdentifier ::= { id-ce 35 }` (RFC 5280 Sections 4.2.1.1 and 5.2.1).
pub const ID_CE_AUTHORITY_KEY_IDENTIFIER: OID<'static> = oid!("2.5.29.35");
/// `id-ce-policyConstraints ::= { id-ce 36 }` (RFC 5280 Section 4.2.1.11).
pub const ID_CE_POLICY_CONSTRAINTS: OID<'static> = oid!("2.5.29.36");
/// `id-ce-freshestCRL ::= { id-ce 46 }` (RFC 5280 Sections 4.2.1.15 and 5.2.6).
pub const ID_CE_FRESHEST_CRL: OID<'static> = oid!("2.5.29.46");
/// `id-ce-inhibitAnyPolicy ::= { id-ce 54 }` (RFC 5280 Section 4.2.1.14).
pub const ID_CE_INHIBIT_ANY_POLICY: OID<'static> = oid!("2.5.29.54");

/// `id-pe ::= { id-pkix 1 }`, the arc of the private Internet extensions (RFC 5280 Section
/// 4.2.2).
pub const ID_PE: OID<'static> = oid!("1.3.6.1.5.5.7.1");
/// `id-pe-authorityInfoAccess ::= { id-pe 1 }` (RFC 5280 Sections 4.2.2.1 and 5.2.7).
pub const ID_PE_AUTHORITY_INFO_ACCESS: OID<'static> = oid!("1.3.6.1.5.5.7.1.1");
/// `id-pe-subjectInfoAccess ::= { id-pe 11 }` (RFC 5280 Section 4.2.2.2).
pub const ID_PE_SUBJECT_INFO_ACCESS: OID<'static> = oid!("1.3.6.1.5.5.7.1.11");
/// `id-qt-cps ::= { id-qt 1 }`, `id-qt` being `{ id-pkix 2 }`: the CPS pointer policy
/// qualifier (RFC 5280 Section 4.2.1.4).
pub const ID_QT_CPS: OID<'static> = oid!("1.3.6.1.5.5.7.2.1");
/// `id-qt-unotice ::= { id-qt 2 }`: the user notice policy qualifier (RFC 5280 Section
/// 4.2.1.4).
pub const ID_QT_UNOTICE: OID<'static> = oid!("1.3.6.1.5.5.7.2.2");
/// `id-ad-ocsp ::= { id-ad 1 }`, `id-ad` being `{ id-pkix 48 }`: the access method of an
/// OCSP responder (RFC 5280 Section 4.2.2.1).
pub const ID_AD_OCSP: OID<'static> = oid!("1.3.6.1.5.5.7.48.1");
/// `id-ad-caIssuers ::= { id-ad 2 }`: certificates issued to the issuing CA (RFC 5280
/// Section 4.2.2.1).
pub const ID_AD_CA_ISSUERS: OID<'static> = oid!("1.3.6.1.5.5.7.48.2");
/// `id-ad-timeStamping ::= { id-ad 3 }`: the subject's time-stamping service (RFC 5280
/// Section 4.2.2.2).
pub const ID_AD_TIME_STAMPING: OID<'static> = oid!("1.3.6.1.5.5.7.48.3");
/// `id-ad-caRepository ::= { id-ad 5 }`: the repository a CA publishes into (RFC 5280
/// Section 4.2.2.2).
pub const ID_AD_CA_REPOSITORY: OID<'static> = oid!("1.3.6.1.5.5.7.48.5");

/// `id-ce-invalidityDate ::= { id-ce 24 }` (RFC 5280 Section 5.3.2), a CRL entry extension.
pub const ID_CE_INVALIDITY_DATE: OID<'static> = oid!("2.5.29.24");
/// `id-ce-certificateIssuer ::= { id-ce 29 }` (RFC 5280 Section 5.3.3), a CRL entry
/// extension.
pub const ID_CE_CERTIFICATE_ISSUER: OID<'static> = oid!("2.5.29.29");
