//! The DER contents of every identifier constant against the arcs RFC 3161, RFC 2634 and
//! RFC 5035 give, encoded here from first principles (X.690 Section 8.19).

use bouncycastle_pkix::asn1::OID;
use bouncycastle_pkix::tsp::oid;
use bouncycastle_pkix::x509::oid::ID_KP_TIME_STAMPING;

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
    let expected: [(OID<'static>, &[u32]); 4] = [
        (oid::ID_CT_TST_INFO, &[1, 2, 840, 113549, 1, 9, 16, 1, 4]),
        (oid::ID_AA_SIGNING_CERTIFICATE, &[1, 2, 840, 113549, 1, 9, 16, 2, 12]),
        (oid::ID_AA_SIGNING_CERTIFICATE_V2, &[1, 2, 840, 113549, 1, 9, 16, 2, 47]),
        // RFC 3161 Section 2.3.
        (ID_KP_TIME_STAMPING, &[1, 3, 6, 1, 5, 5, 7, 3, 8]),
    ];
    for (oid, arcs) in expected {
        assert_eq!(oid.as_bytes(), encode(arcs), "{oid}");
    }
}
