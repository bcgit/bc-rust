//! The DER contents of every identifier constant against the arcs RFC 5280 gives, encoded
//! here from first principles (X.690 Section 8.19: the first two arcs as `40 * X + Y`, each
//! arc in base 128 with the high bit set on every octet but the last).

use bouncycastle_pkix::asn1::OID;
use bouncycastle_pkix::x509::oid;

fn encode(arcs: &[u32]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut values = vec![40 * arcs[0] + arcs[1]];
    values.extend_from_slice(&arcs[2..]);
    for value in values {
        let mut octets = vec![(value & 0x7F) as u8];
        let mut rest = value >> 7;
        while rest != 0 {
            octets.push((rest & 0x7F) as u8 | 0x80);
            rest >>= 7;
        }
        octets.reverse();
        out.extend_from_slice(&octets);
    }
    out
}

#[test]
fn constants_match_the_rfc_arcs() {
    let expected: [(OID<'static>, &[u32]); 122] = [
        (oid::ID_CE, &[2, 5, 29]),
        (oid::ID_CE_SUBJECT_KEY_IDENTIFIER, &[2, 5, 29, 14]),
        (oid::ID_CE_KEY_USAGE, &[2, 5, 29, 15]),
        (oid::ID_CE_BASIC_CONSTRAINTS, &[2, 5, 29, 19]),
        // RFC 5280 Sections 4.2.1, 4.2.2 and 5.2
        (oid::ID_CE_INVALIDITY_DATE, &[2, 5, 29, 24]),
        (oid::ID_CE_CERTIFICATE_ISSUER, &[2, 5, 29, 29]),
        (oid::ID_CE_SUBJECT_DIRECTORY_ATTRIBUTES, &[2, 5, 29, 9]),
        (oid::ID_CE_SUBJECT_ALT_NAME, &[2, 5, 29, 17]),
        (oid::ID_CE_ISSUER_ALT_NAME, &[2, 5, 29, 18]),
        (oid::ID_CE_DELTA_CRL_INDICATOR, &[2, 5, 29, 27]),
        (oid::ID_CE_NAME_CONSTRAINTS, &[2, 5, 29, 30]),
        (oid::ID_CE_CERTIFICATE_POLICIES, &[2, 5, 29, 32]),
        (oid::ANY_POLICY, &[2, 5, 29, 32, 0]),
        (oid::ID_CE_POLICY_MAPPINGS, &[2, 5, 29, 33]),
        (oid::ID_CE_AUTHORITY_KEY_IDENTIFIER, &[2, 5, 29, 35]),
        (oid::ID_CE_POLICY_CONSTRAINTS, &[2, 5, 29, 36]),
        (oid::ID_CE_FRESHEST_CRL, &[2, 5, 29, 46]),
        (oid::ID_CE_INHIBIT_ANY_POLICY, &[2, 5, 29, 54]),
        (oid::ID_PE, &[1, 3, 6, 1, 5, 5, 7, 1]),
        (oid::ID_PE_AUTHORITY_INFO_ACCESS, &[1, 3, 6, 1, 5, 5, 7, 1, 1]),
        (oid::ID_PE_SUBJECT_INFO_ACCESS, &[1, 3, 6, 1, 5, 5, 7, 1, 11]),
        (oid::ID_QT_CPS, &[1, 3, 6, 1, 5, 5, 7, 2, 1]),
        (oid::ID_QT_UNOTICE, &[1, 3, 6, 1, 5, 5, 7, 2, 2]),
        (oid::ID_AD_OCSP, &[1, 3, 6, 1, 5, 5, 7, 48, 1]),
        (oid::ID_AD_CA_ISSUERS, &[1, 3, 6, 1, 5, 5, 7, 48, 2]),
        (oid::ID_AD_TIME_STAMPING, &[1, 3, 6, 1, 5, 5, 7, 48, 3]),
        (oid::ID_AD_CA_REPOSITORY, &[1, 3, 6, 1, 5, 5, 7, 48, 5]),
        (oid::ID_AT, &[2, 5, 4]),
        (oid::ID_AT_NAME, &[2, 5, 4, 41]),
        (oid::ID_AT_SURNAME, &[2, 5, 4, 4]),
        (oid::ID_AT_GIVEN_NAME, &[2, 5, 4, 42]),
        (oid::ID_AT_INITIALS, &[2, 5, 4, 43]),
        (oid::ID_AT_GENERATION_QUALIFIER, &[2, 5, 4, 44]),
        (oid::ID_AT_COMMON_NAME, &[2, 5, 4, 3]),
        (oid::ID_AT_LOCALITY_NAME, &[2, 5, 4, 7]),
        (oid::ID_AT_STATE_OR_PROVINCE_NAME, &[2, 5, 4, 8]),
        (oid::ID_AT_ORGANIZATION_NAME, &[2, 5, 4, 10]),
        (oid::ID_AT_ORGANIZATIONAL_UNIT_NAME, &[2, 5, 4, 11]),
        (oid::ID_AT_TITLE, &[2, 5, 4, 12]),
        (oid::ID_AT_DN_QUALIFIER, &[2, 5, 4, 46]),
        (oid::ID_AT_COUNTRY_NAME, &[2, 5, 4, 6]),
        (oid::ID_AT_SERIAL_NUMBER, &[2, 5, 4, 5]),
        (oid::ID_AT_PSEUDONYM, &[2, 5, 4, 65]),
        (oid::ID_DOMAIN_COMPONENT, &[0, 9, 2342, 19200300, 100, 1, 25]),
        (oid::ID_EMAIL_ADDRESS, &[1, 2, 840, 113549, 1, 9, 1]),
        // RFC 5758 Section 3.2
        (oid::ECDSA_WITH_SHA224, &[1, 2, 840, 10045, 4, 3, 1]),
        (oid::ECDSA_WITH_SHA256, &[1, 2, 840, 10045, 4, 3, 2]),
        (oid::ECDSA_WITH_SHA384, &[1, 2, 840, 10045, 4, 3, 3]),
        (oid::ECDSA_WITH_SHA512, &[1, 2, 840, 10045, 4, 3, 4]),
        // RFC 9881 Section 2
        (oid::ID_ML_DSA_44, &[2, 16, 840, 1, 101, 3, 4, 3, 17]),
        (oid::ID_ML_DSA_65, &[2, 16, 840, 1, 101, 3, 4, 3, 18]),
        (oid::ID_ML_DSA_87, &[2, 16, 840, 1, 101, 3, 4, 3, 19]),
        // RFC 9802 Section 4
        (oid::ID_ALG_HSS_LMS_HASHSIG, &[1, 2, 840, 113549, 1, 9, 16, 3, 17]),
        // RFC 9909 Section 3
        (oid::ID_SLH_DSA_SHA2_128S, &[2, 16, 840, 1, 101, 3, 4, 3, 20]),
        (oid::ID_SLH_DSA_SHA2_128F, &[2, 16, 840, 1, 101, 3, 4, 3, 21]),
        (oid::ID_SLH_DSA_SHA2_192S, &[2, 16, 840, 1, 101, 3, 4, 3, 22]),
        (oid::ID_SLH_DSA_SHA2_192F, &[2, 16, 840, 1, 101, 3, 4, 3, 23]),
        (oid::ID_SLH_DSA_SHA2_256S, &[2, 16, 840, 1, 101, 3, 4, 3, 24]),
        (oid::ID_SLH_DSA_SHA2_256F, &[2, 16, 840, 1, 101, 3, 4, 3, 25]),
        (oid::ID_SLH_DSA_SHAKE_128S, &[2, 16, 840, 1, 101, 3, 4, 3, 26]),
        (oid::ID_SLH_DSA_SHAKE_128F, &[2, 16, 840, 1, 101, 3, 4, 3, 27]),
        (oid::ID_SLH_DSA_SHAKE_192S, &[2, 16, 840, 1, 101, 3, 4, 3, 28]),
        (oid::ID_SLH_DSA_SHAKE_192F, &[2, 16, 840, 1, 101, 3, 4, 3, 29]),
        (oid::ID_SLH_DSA_SHAKE_256S, &[2, 16, 840, 1, 101, 3, 4, 3, 30]),
        (oid::ID_SLH_DSA_SHAKE_256F, &[2, 16, 840, 1, 101, 3, 4, 3, 31]),
        // RFC 10073 Section 6
        (oid::ID_MLDSA44_RSA2048_PSS_SHA256, &[1, 3, 6, 1, 5, 5, 7, 6, 37]),
        (oid::ID_MLDSA44_RSA2048_PKCS15_SHA256, &[1, 3, 6, 1, 5, 5, 7, 6, 38]),
        (oid::ID_MLDSA44_ED25519_SHA512, &[1, 3, 6, 1, 5, 5, 7, 6, 39]),
        (oid::ID_MLDSA44_ECDSA_P256_SHA256, &[1, 3, 6, 1, 5, 5, 7, 6, 40]),
        (oid::ID_MLDSA65_RSA3072_PSS_SHA512, &[1, 3, 6, 1, 5, 5, 7, 6, 41]),
        (oid::ID_MLDSA65_RSA3072_PKCS15_SHA512, &[1, 3, 6, 1, 5, 5, 7, 6, 42]),
        (oid::ID_MLDSA65_RSA4096_PSS_SHA512, &[1, 3, 6, 1, 5, 5, 7, 6, 43]),
        (oid::ID_MLDSA65_RSA4096_PKCS15_SHA512, &[1, 3, 6, 1, 5, 5, 7, 6, 44]),
        (oid::ID_MLDSA65_ECDSA_P256_SHA512, &[1, 3, 6, 1, 5, 5, 7, 6, 45]),
        (oid::ID_MLDSA65_ECDSA_P384_SHA512, &[1, 3, 6, 1, 5, 5, 7, 6, 46]),
        (oid::ID_MLDSA65_ECDSA_BRAINPOOLP256R1_SHA512, &[1, 3, 6, 1, 5, 5, 7, 6, 47]),
        (oid::ID_MLDSA65_ED25519_SHA512, &[1, 3, 6, 1, 5, 5, 7, 6, 48]),
        (oid::ID_MLDSA87_ECDSA_P384_SHA512, &[1, 3, 6, 1, 5, 5, 7, 6, 49]),
        (oid::ID_MLDSA87_ECDSA_BRAINPOOLP384R1_SHA512, &[1, 3, 6, 1, 5, 5, 7, 6, 50]),
        (oid::ID_MLDSA87_ED448_SHAKE256, &[1, 3, 6, 1, 5, 5, 7, 6, 51]),
        (oid::ID_MLDSA87_RSA3072_PSS_SHA512, &[1, 3, 6, 1, 5, 5, 7, 6, 52]),
        (oid::ID_MLDSA87_RSA4096_PSS_SHA512, &[1, 3, 6, 1, 5, 5, 7, 6, 53]),
        (oid::ID_MLDSA87_ECDSA_P521_SHA512, &[1, 3, 6, 1, 5, 5, 7, 6, 54]),
        // RFC 4055 Sections 1.2 and 5
        (oid::RSA_ENCRYPTION, &[1, 2, 840, 113549, 1, 1, 1]),
        (oid::SHA224_WITH_RSA_ENCRYPTION, &[1, 2, 840, 113549, 1, 1, 14]),
        (oid::SHA256_WITH_RSA_ENCRYPTION, &[1, 2, 840, 113549, 1, 1, 11]),
        (oid::SHA384_WITH_RSA_ENCRYPTION, &[1, 2, 840, 113549, 1, 1, 12]),
        (oid::SHA512_WITH_RSA_ENCRYPTION, &[1, 2, 840, 113549, 1, 1, 13]),
        // RFC 3279 Section 2.2.1
        (oid::SHA1_WITH_RSA_ENCRYPTION, &[1, 2, 840, 113549, 1, 1, 5]),
        // RFC 4055 Sections 2.2 and 3.1
        (oid::ID_MGF1, &[1, 2, 840, 113549, 1, 1, 8]),
        (oid::ID_RSASSA_PSS, &[1, 2, 840, 113549, 1, 1, 10]),
        // RFC 8692 Section 3
        (oid::ID_RSASSA_PSS_SHAKE128, &[1, 3, 6, 1, 5, 5, 7, 6, 30]),
        (oid::ID_RSASSA_PSS_SHAKE256, &[1, 3, 6, 1, 5, 5, 7, 6, 31]),
        // RFC 5480 Section 2.1.1 and 2.1.1.1
        (oid::ID_EC_PUBLIC_KEY, &[1, 2, 840, 10045, 2, 1]),
        (oid::SECP256R1, &[1, 2, 840, 10045, 3, 1, 7]),
        (oid::SECP384R1, &[1, 3, 132, 0, 34]),
        (oid::SECP521R1, &[1, 3, 132, 0, 35]),
        // SEC 2 v2 Appendix A.2.1
        (oid::SECP256K1, &[1, 3, 132, 0, 10]),
        (oid::SM2P256V1, &[1, 2, 156, 10197, 1, 301]),
        (oid::SM2_WITH_SM3, &[1, 2, 156, 10197, 1, 501]),
        // RFC 5639 Section 4.1
        (oid::BRAINPOOL_P256R1, &[1, 3, 36, 3, 3, 2, 8, 1, 1, 7]),
        (oid::BRAINPOOL_P384R1, &[1, 3, 36, 3, 3, 2, 8, 1, 1, 11]),
        (oid::BRAINPOOL_P512R1, &[1, 3, 36, 3, 3, 2, 8, 1, 1, 13]),
        (oid::ID_CE_CRL_NUMBER, &[2, 5, 29, 20]),
        (oid::ID_CE_CRL_REASONS, &[2, 5, 29, 21]),
        (oid::ID_CE_ISSUING_DISTRIBUTION_POINT, &[2, 5, 29, 28]),
        (oid::ID_CE_CRL_DISTRIBUTION_POINTS, &[2, 5, 29, 31]),
        (oid::ID_CE_EXT_KEY_USAGE, &[2, 5, 29, 37]),
        (oid::ANY_EXTENDED_KEY_USAGE, &[2, 5, 29, 37, 0]),
        (oid::ID_KP_SERVER_AUTH, &[1, 3, 6, 1, 5, 5, 7, 3, 1]),
        (oid::ID_KP_CLIENT_AUTH, &[1, 3, 6, 1, 5, 5, 7, 3, 2]),
        (oid::ID_KP_CODE_SIGNING, &[1, 3, 6, 1, 5, 5, 7, 3, 3]),
        (oid::ID_KP_EMAIL_PROTECTION, &[1, 3, 6, 1, 5, 5, 7, 3, 4]),
        (oid::ID_KP_TIME_STAMPING, &[1, 3, 6, 1, 5, 5, 7, 3, 8]),
        (oid::ID_KP_OCSP_SIGNING, &[1, 3, 6, 1, 5, 5, 7, 3, 9]),
        (oid::ID_RSAES_OAEP, &[1, 2, 840, 113549, 1, 1, 7]),
        (oid::ID_P_SPECIFIED, &[1, 2, 840, 113549, 1, 1, 9]),
        (oid::ID_ALG_ML_KEM_512, &[2, 16, 840, 1, 101, 3, 4, 4, 1]),
        (oid::ID_ALG_ML_KEM_768, &[2, 16, 840, 1, 101, 3, 4, 4, 2]),
        (oid::ID_ALG_ML_KEM_1024, &[2, 16, 840, 1, 101, 3, 4, 4, 3]),
        (oid::ID_X25519, &[1, 3, 101, 110]),
        (oid::ID_X448, &[1, 3, 101, 111]),
    ];
    for (oid, arcs) in expected {
        assert_eq!(oid.as_bytes(), encode(arcs), "{oid}");
        let decoded: Vec<u128> = oid.arcs().collect();
        assert_eq!(decoded, arcs.iter().map(|&a| u128::from(a)).collect::<Vec<_>>());
    }
    // The two extension identifiers are under id-ce, the attributes under id-at.
    assert!(oid::ID_CE_KEY_USAGE.as_bytes().starts_with(oid::ID_CE.as_bytes()));
    assert!(oid::ID_AT_COMMON_NAME.as_bytes().starts_with(oid::ID_AT.as_bytes()));
}
