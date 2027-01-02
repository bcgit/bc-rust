//! The object identifiers of the algorithms the operators name that belong to no one format:
//! the SHA-2 digests (RFC 5754 Section 2) and AES content encryption and key wrap (RFC 3565,
//! RFC 5084, RFC 5649, NIST's AES module). Each is checked arc by arc in
//! `tests/operator/operator_oid_tests.rs`.

use crate::asn1::{OID, oid};

/// `id-sha1 ::= { iso(1) identified-organization(3) oiw(14) secsig(3) algorithms(2) 26 }`
/// (RFC 4055 Section 2.1).
pub const ID_SHA1: OID<'static> = oid!("1.3.14.3.2.26");

/// `id-sha224 ::= { joint-iso-itu-t(2) country(16) us(840) organization(1) gov(101) csor(3)
/// nistalgorithm(4) hashalgs(2) 4 }` (RFC 5754 Section 2.1).
pub const ID_SHA224: OID<'static> = oid!("2.16.840.1.101.3.4.2.4");

/// `id-sha256 ::= { .. hashalgs(2) 1 }` (RFC 5754 Section 2.2).
pub const ID_SHA256: OID<'static> = oid!("2.16.840.1.101.3.4.2.1");

/// `id-sha384 ::= { .. hashalgs(2) 2 }` (RFC 5754 Section 2.3).
pub const ID_SHA384: OID<'static> = oid!("2.16.840.1.101.3.4.2.2");

/// `id-sha512 ::= { .. hashalgs(2) 3 }` (RFC 5754 Section 2.4).
pub const ID_SHA512: OID<'static> = oid!("2.16.840.1.101.3.4.2.3");
/// `id-sha3-512 ::= { hashAlgs 10 }`, with `hashAlgs ::= { joint-iso-itu-t(2) country(16)
/// us(840) organization(1) gov(101) csor(3) nistAlgorithm(4) 2 }` (NIST's Computer Security
/// Objects Register, "SHA-3 family").
pub const ID_SHA3_512: OID<'static> = oid!("2.16.840.1.101.3.4.2.10");
/// `id-shake128 ::= { joint-iso-itu-t(2) country(16) us(840) organization(1) gov(101) csor(3)
/// nistAlgorithm(4) 2 11 }` (RFC 8702 Section 2): SHAKE128 as a digest, with a 256-bit output
/// and absent parameters.
pub const ID_SHAKE128: OID<'static> = oid!("2.16.840.1.101.3.4.2.11");
/// `id-shake256 ::= { hashAlgs 12 }` (RFC 8419 Section 2.3): SHAKE256 as a digest, with a
/// 512-bit output.
pub const ID_SHAKE256: OID<'static> = oid!("2.16.840.1.101.3.4.2.12");
/// `id-shake256-len`, SHAKE256 with its output length in bits as the parameter (RFC 8419
/// Section 2.3).
pub const ID_SHAKE256_LEN: OID<'static> = oid!("2.16.840.1.101.3.4.2.18");

/// SM3 as a digest, `1.2.156.10197.1.401`: the arcs `bouncycastle-digest` gives the hash,
/// which are those of OpenSSL 3.0 (`SM3`) and Bouncy Castle Java (`GMObjectIdentifiers.sm3`).
pub const ID_SM3: OID<'static> = oid!("1.2.156.10197.1.401");

/// `id-aes128-CBC ::= { aes 2 }`, with `aes ::= { joint-iso-itu-t(2) country(16) us(840)
/// organization(1) gov(101) csor(3) nistAlgorithm(4) 1 }` (RFC 3565 Section 4.1).
pub const ID_AES128_CBC: OID<'static> = oid!("2.16.840.1.101.3.4.1.2");
/// `id-aes192-CBC ::= { aes 22 }` (RFC 3565 Section 4.1).
pub const ID_AES192_CBC: OID<'static> = oid!("2.16.840.1.101.3.4.1.22");
/// `id-aes256-CBC ::= { aes 42 }` (RFC 3565 Section 4.1).
pub const ID_AES256_CBC: OID<'static> = oid!("2.16.840.1.101.3.4.1.42");

/// `id-aes128-CFB ::= { aes 4 }` (NIST's AES module, `aes1.asn`), the segment size being the
/// `numberOfBits` of its `CFBParameters`.
pub const ID_AES128_CFB: OID<'static> = oid!("2.16.840.1.101.3.4.1.4");
/// `id-aes192-CFB ::= { aes 24 }` (NIST's AES module).
pub const ID_AES192_CFB: OID<'static> = oid!("2.16.840.1.101.3.4.1.24");
/// `id-aes256-CFB ::= { aes 44 }` (NIST's AES module).
pub const ID_AES256_CFB: OID<'static> = oid!("2.16.840.1.101.3.4.1.44");

/// `id-aes128-wrap ::= { aes 5 }` (RFC 3565 Section 2.3.2).
pub const ID_AES128_WRAP: OID<'static> = oid!("2.16.840.1.101.3.4.1.5");
/// `id-aes192-wrap ::= { aes 25 }` (RFC 3565 Section 2.3.2).
pub const ID_AES192_WRAP: OID<'static> = oid!("2.16.840.1.101.3.4.1.25");
/// `id-aes256-wrap ::= { aes 45 }` (RFC 3565 Section 2.3.2).
pub const ID_AES256_WRAP: OID<'static> = oid!("2.16.840.1.101.3.4.1.45");

/// `des-EDE3-CBC ::= { iso(1) member-body(2) us(840) rsadsi(113549) encryptionAlgorithm(3)
/// 7 }` (RFC 8018 Appendix B.2.2), three-key triple-DES in CBC with its IV as the
/// parameters.
pub const DES_EDE3_CBC: OID<'static> = oid!("1.2.840.113549.3.7");
/// `id-alg-ecdhPop-static-sha224-hmac-sha224 ::= { id-pkix id-alg(6) 25 }` (RFC 6955 Section 6.1).
pub const ID_ALG_ECDH_POP_STATIC_SHA224_HMAC_SHA224: OID<'static> = oid!("1.3.6.1.5.5.7.6.25");
/// `id-alg-ecdhPop-static-sha256-hmac-sha256 ::= { id-pkix id-alg(6) 26 }` (RFC 6955 Section 6.1).
pub const ID_ALG_ECDH_POP_STATIC_SHA256_HMAC_SHA256: OID<'static> = oid!("1.3.6.1.5.5.7.6.26");
/// `id-alg-ecdhPop-static-sha384-hmac-sha384 ::= { id-pkix id-alg(6) 27 }` (RFC 6955 Section 6.1).
pub const ID_ALG_ECDH_POP_STATIC_SHA384_HMAC_SHA384: OID<'static> = oid!("1.3.6.1.5.5.7.6.27");
/// `id-alg-ecdhPop-static-sha512-hmac-sha512 ::= { id-pkix id-alg(6) 28 }` (RFC 6955 Section 6.1).
pub const ID_ALG_ECDH_POP_STATIC_SHA512_HMAC_SHA512: OID<'static> = oid!("1.3.6.1.5.5.7.6.28");
/// `id-alg-PWRI-KEK ::= { iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) pkcs-9(9)
/// smime(16) alg(3) 9 }` (RFC 3211 Section 2.2), a password recipient's key wrap with the
/// key-encryption key's cipher as its parameters.
pub const ID_ALG_PWRI_KEK: OID<'static> = oid!("1.2.840.113549.1.9.16.3.9");

/// `id-alg-hkdf-with-sha256 ::= { iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1)
/// pkcs-9(9) smime(16) alg(3) 28 }` (RFC 8619 Section 2); parameters absent, as for the two
/// below.
pub const ID_ALG_HKDF_WITH_SHA256: OID<'static> = oid!("1.2.840.113549.1.9.16.3.28");
/// `id-alg-hkdf-with-sha384 ::= { .. alg(3) 29 }` (RFC 8619 Section 2).
pub const ID_ALG_HKDF_WITH_SHA384: OID<'static> = oid!("1.2.840.113549.1.9.16.3.29");
/// `id-alg-hkdf-with-sha512 ::= { .. alg(3) 30 }` (RFC 8619 Section 2).
pub const ID_ALG_HKDF_WITH_SHA512: OID<'static> = oid!("1.2.840.113549.1.9.16.3.30");

/// `id-aes128-GCM ::= { aes 6 }` (RFC 5084 Section 3.2), with `GCMParameters`, as for the
/// two below.
pub const ID_AES128_GCM: OID<'static> = oid!("2.16.840.1.101.3.4.1.6");
/// `id-aes192-GCM ::= { aes 26 }` (RFC 5084 Section 3.2).
pub const ID_AES192_GCM: OID<'static> = oid!("2.16.840.1.101.3.4.1.26");
/// `id-aes256-GCM ::= { aes 46 }` (RFC 5084 Section 3.2).
pub const ID_AES256_GCM: OID<'static> = oid!("2.16.840.1.101.3.4.1.46");

/// `id-aes128-CCM ::= { aes 7 }` (RFC 5084 Section 3.1), with `CCMParameters`, as for the
/// two below.
pub const ID_AES128_CCM: OID<'static> = oid!("2.16.840.1.101.3.4.1.7");
/// `id-aes192-CCM ::= { aes 27 }` (RFC 5084 Section 3.1).
pub const ID_AES192_CCM: OID<'static> = oid!("2.16.840.1.101.3.4.1.27");
/// `id-aes256-CCM ::= { aes 47 }` (RFC 5084 Section 3.1).
pub const ID_AES256_CCM: OID<'static> = oid!("2.16.840.1.101.3.4.1.47");

/// `id-aes128-wrap-pad ::= { aes 8 }` (RFC 5649 Section 5), the AES key wrap with padding:
/// "the AlgorithmIdentifier parameter field MUST be absent", as for the two below.
pub const ID_AES128_WRAP_PAD: OID<'static> = oid!("2.16.840.1.101.3.4.1.8");
/// `id-aes192-wrap-pad ::= { aes 28 }` (RFC 5649 Section 5).
pub const ID_AES192_WRAP_PAD: OID<'static> = oid!("2.16.840.1.101.3.4.1.28");
/// `id-aes256-wrap-pad ::= { aes 48 }` (RFC 5649 Section 5).
pub const ID_AES256_WRAP_PAD: OID<'static> = oid!("2.16.840.1.101.3.4.1.48");

/// `dhSinglePass-stdDH-sha224kdf-scheme ::= { secg-scheme 11 0 }` (RFC 5753 Section 7.1.4):
/// ephemeral-static ECDH with the X9.63 KDF over the hash named, the key wrap as the
/// parameters, as for the seven below.
pub const DH_SINGLE_PASS_STD_DH_SHA224KDF_SCHEME: OID<'static> = oid!("1.3.132.1.11.0");
/// `dhSinglePass-stdDH-sha256kdf-scheme ::= { secg-scheme 11 1 }`.
pub const DH_SINGLE_PASS_STD_DH_SHA256KDF_SCHEME: OID<'static> = oid!("1.3.132.1.11.1");
/// `dhSinglePass-stdDH-sha384kdf-scheme ::= { secg-scheme 11 2 }`.
pub const DH_SINGLE_PASS_STD_DH_SHA384KDF_SCHEME: OID<'static> = oid!("1.3.132.1.11.2");
/// `dhSinglePass-stdDH-sha512kdf-scheme ::= { secg-scheme 11 3 }`.
pub const DH_SINGLE_PASS_STD_DH_SHA512KDF_SCHEME: OID<'static> = oid!("1.3.132.1.11.3");
/// `dhSinglePass-cofactorDH-sha224kdf-scheme ::= { secg-scheme 14 0 }`.
pub const DH_SINGLE_PASS_COFACTOR_DH_SHA224KDF_SCHEME: OID<'static> = oid!("1.3.132.1.14.0");
/// `dhSinglePass-cofactorDH-sha256kdf-scheme ::= { secg-scheme 14 1 }`.
pub const DH_SINGLE_PASS_COFACTOR_DH_SHA256KDF_SCHEME: OID<'static> = oid!("1.3.132.1.14.1");
/// `dhSinglePass-cofactorDH-sha384kdf-scheme ::= { secg-scheme 14 2 }`.
pub const DH_SINGLE_PASS_COFACTOR_DH_SHA384KDF_SCHEME: OID<'static> = oid!("1.3.132.1.14.2");
/// `dhSinglePass-cofactorDH-sha512kdf-scheme ::= { secg-scheme 14 3 }`.
pub const DH_SINGLE_PASS_COFACTOR_DH_SHA512KDF_SCHEME: OID<'static> = oid!("1.3.132.1.14.3");

/// `dhSinglePass-stdDH-hkdf-sha256-scheme ::= { smime-alg 19 }` (RFC 8418 Section 7): ECDH
/// with HKDF over the hash named, the key wrap as the parameters, as for the two below.
pub const DH_SINGLE_PASS_STD_DH_HKDF_SHA256_SCHEME: OID<'static> =
    oid!("1.2.840.113549.1.9.16.3.19");
/// `dhSinglePass-stdDH-hkdf-sha384-scheme ::= { smime-alg 20 }`.
pub const DH_SINGLE_PASS_STD_DH_HKDF_SHA384_SCHEME: OID<'static> =
    oid!("1.2.840.113549.1.9.16.3.20");
/// `dhSinglePass-stdDH-hkdf-sha512-scheme ::= { smime-alg 21 }`.
pub const DH_SINGLE_PASS_STD_DH_HKDF_SHA512_SCHEME: OID<'static> =
    oid!("1.2.840.113549.1.9.16.3.21");
