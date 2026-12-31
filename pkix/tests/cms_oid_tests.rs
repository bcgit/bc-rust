//! The DER contents of every identifier constant against the arcs RFC 5652 gives (RFC 6211 for the algorithm protection attribute), encoded
//! here from first principles (X.690 Section 8.19).

use bouncycastle_pkix::asn1::OID;
use bouncycastle_pkix::cms::oid;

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
    let expected: [(OID<'static>, &[u32]); 12] = [
        (oid::ID_CT_CONTENT_INFO, &[1, 2, 840, 113549, 1, 9, 16, 1, 6]),
        (oid::ID_DATA, &[1, 2, 840, 113549, 1, 7, 1]),
        (oid::ID_SIGNED_DATA, &[1, 2, 840, 113549, 1, 7, 2]),
        (oid::ID_CONTENT_TYPE, &[1, 2, 840, 113549, 1, 9, 3]),
        (oid::ID_MESSAGE_DIGEST, &[1, 2, 840, 113549, 1, 9, 4]),
        (oid::ID_SIGNING_TIME, &[1, 2, 840, 113549, 1, 9, 5]),
        (oid::ID_COUNTERSIGNATURE, &[1, 2, 840, 113549, 1, 9, 6]),
        (oid::ID_AA_CMS_ALGORITHM_PROTECTION, &[1, 2, 840, 113549, 1, 9, 52]),
        (oid::ID_ENVELOPED_DATA, &[1, 2, 840, 113549, 1, 7, 3]),
        (oid::ID_ORI_KEM, &[1, 2, 840, 113549, 1, 9, 16, 13, 3]),
        (oid::ID_CT_AUTH_DATA, &[1, 2, 840, 113549, 1, 9, 16, 1, 2]),
        (oid::ID_CT_AUTH_ENVELOPED_DATA, &[1, 2, 840, 113549, 1, 9, 16, 1, 23]),
    ];
    for (oid, arcs) in expected {
        assert_eq!(oid.as_bytes(), encode(arcs), "{oid}");
    }
}
