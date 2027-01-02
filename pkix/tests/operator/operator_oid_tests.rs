//! The DER contents of every identifier constant against the arcs RFC 5754, RFC 8702, RFC
//! 3565, RFC 3211, RFC 5084, RFC 5649, RFC 6955, RFC 8018 and
//! NIST's AES module and Computer Security Objects Register give, encoded here from first
//! principles (X.690 Section 8.19).

use bouncycastle_pkix::asn1::OID;
use bouncycastle_pkix::operator::oid;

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
    let expected: [(OID<'static>, &[u32]); 46] = [
        (oid::ID_SHA1, &[1, 3, 14, 3, 2, 26]),
        (oid::ID_SHA224, &[2, 16, 840, 1, 101, 3, 4, 2, 4]),
        (oid::ID_SHA256, &[2, 16, 840, 1, 101, 3, 4, 2, 1]),
        (oid::ID_SHA384, &[2, 16, 840, 1, 101, 3, 4, 2, 2]),
        (oid::ID_SHA512, &[2, 16, 840, 1, 101, 3, 4, 2, 3]),
        (oid::ID_SHA3_512, &[2, 16, 840, 1, 101, 3, 4, 2, 10]),
        // RFC 8702 Section 2
        (oid::ID_SHAKE128, &[2, 16, 840, 1, 101, 3, 4, 2, 11]),
        (oid::ID_SM3, &[1, 2, 156, 10197, 1, 401]),
        (oid::ID_AES128_CBC, &[2, 16, 840, 1, 101, 3, 4, 1, 2]),
        (oid::ID_AES192_CBC, &[2, 16, 840, 1, 101, 3, 4, 1, 22]),
        (oid::ID_AES256_CBC, &[2, 16, 840, 1, 101, 3, 4, 1, 42]),
        (oid::ID_AES128_CFB, &[2, 16, 840, 1, 101, 3, 4, 1, 4]),
        (oid::ID_AES192_CFB, &[2, 16, 840, 1, 101, 3, 4, 1, 24]),
        (oid::ID_AES256_CFB, &[2, 16, 840, 1, 101, 3, 4, 1, 44]),
        (oid::ID_AES128_WRAP, &[2, 16, 840, 1, 101, 3, 4, 1, 5]),
        (oid::ID_AES192_WRAP, &[2, 16, 840, 1, 101, 3, 4, 1, 25]),
        (oid::ID_AES256_WRAP, &[2, 16, 840, 1, 101, 3, 4, 1, 45]),
        (oid::DES_EDE3_CBC, &[1, 2, 840, 113549, 3, 7]),
        (oid::ID_ALG_PWRI_KEK, &[1, 2, 840, 113549, 1, 9, 16, 3, 9]),
        (oid::ID_ALG_HKDF_WITH_SHA256, &[1, 2, 840, 113549, 1, 9, 16, 3, 28]),
        (oid::ID_ALG_HKDF_WITH_SHA384, &[1, 2, 840, 113549, 1, 9, 16, 3, 29]),
        (oid::ID_ALG_HKDF_WITH_SHA512, &[1, 2, 840, 113549, 1, 9, 16, 3, 30]),
        (oid::ID_AES128_GCM, &[2, 16, 840, 1, 101, 3, 4, 1, 6]),
        (oid::ID_AES192_GCM, &[2, 16, 840, 1, 101, 3, 4, 1, 26]),
        (oid::ID_AES256_GCM, &[2, 16, 840, 1, 101, 3, 4, 1, 46]),
        // RFC 5084 Section 3.1
        (oid::ID_AES128_CCM, &[2, 16, 840, 1, 101, 3, 4, 1, 7]),
        (oid::ID_AES192_CCM, &[2, 16, 840, 1, 101, 3, 4, 1, 27]),
        (oid::ID_AES256_CCM, &[2, 16, 840, 1, 101, 3, 4, 1, 47]),
        // RFC 5649 Section 5
        (oid::ID_AES128_WRAP_PAD, &[2, 16, 840, 1, 101, 3, 4, 1, 8]),
        (oid::ID_AES192_WRAP_PAD, &[2, 16, 840, 1, 101, 3, 4, 1, 28]),
        (oid::ID_AES256_WRAP_PAD, &[2, 16, 840, 1, 101, 3, 4, 1, 48]),
        (oid::DH_SINGLE_PASS_STD_DH_SHA224KDF_SCHEME, &[1, 3, 132, 1, 11, 0]),
        (oid::DH_SINGLE_PASS_STD_DH_SHA256KDF_SCHEME, &[1, 3, 132, 1, 11, 1]),
        (oid::DH_SINGLE_PASS_STD_DH_SHA384KDF_SCHEME, &[1, 3, 132, 1, 11, 2]),
        (oid::DH_SINGLE_PASS_STD_DH_SHA512KDF_SCHEME, &[1, 3, 132, 1, 11, 3]),
        (oid::DH_SINGLE_PASS_COFACTOR_DH_SHA224KDF_SCHEME, &[1, 3, 132, 1, 14, 0]),
        (oid::DH_SINGLE_PASS_COFACTOR_DH_SHA256KDF_SCHEME, &[1, 3, 132, 1, 14, 1]),
        (oid::DH_SINGLE_PASS_COFACTOR_DH_SHA384KDF_SCHEME, &[1, 3, 132, 1, 14, 2]),
        (oid::DH_SINGLE_PASS_COFACTOR_DH_SHA512KDF_SCHEME, &[1, 3, 132, 1, 14, 3]),
        (oid::DH_SINGLE_PASS_STD_DH_HKDF_SHA256_SCHEME, &[1, 2, 840, 113549, 1, 9, 16, 3, 19]),
        (oid::DH_SINGLE_PASS_STD_DH_HKDF_SHA384_SCHEME, &[1, 2, 840, 113549, 1, 9, 16, 3, 20]),
        (oid::DH_SINGLE_PASS_STD_DH_HKDF_SHA512_SCHEME, &[1, 2, 840, 113549, 1, 9, 16, 3, 21]),
        // RFC 6955 Section 6.1
        (oid::ID_ALG_ECDH_POP_STATIC_SHA224_HMAC_SHA224, &[1, 3, 6, 1, 5, 5, 7, 6, 25]),
        (oid::ID_ALG_ECDH_POP_STATIC_SHA256_HMAC_SHA256, &[1, 3, 6, 1, 5, 5, 7, 6, 26]),
        (oid::ID_ALG_ECDH_POP_STATIC_SHA384_HMAC_SHA384, &[1, 3, 6, 1, 5, 5, 7, 6, 27]),
        (oid::ID_ALG_ECDH_POP_STATIC_SHA512_HMAC_SHA512, &[1, 3, 6, 1, 5, 5, 7, 6, 28]),
    ];
    for (oid, arcs) in expected {
        assert_eq!(oid.as_bytes(), encode(arcs), "{oid}");
    }
}

/// The identifiers the password-based operators define beside their parameters: RFC 7914
/// Section 7 and the Computer Security Objects Register's "HMAC with SHA-3 family".
#[cfg(feature = "pbe")]
#[test]
fn password_based_constants_match_their_arcs() {
    use bouncycastle_pkix::operator::mac::ID_HMAC_WITH_SHA3_512;
    use bouncycastle_pkix::operator::pbe::ID_SCRYPT;

    assert_eq!(ID_SCRYPT.as_bytes(), encode(&[1, 3, 6, 1, 4, 1, 11591, 4, 11]));
    assert_eq!(ID_HMAC_WITH_SHA3_512.as_bytes(), encode(&[2, 16, 840, 1, 101, 3, 4, 2, 16]));
}
