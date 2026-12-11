//! What CMS takes from X.509 beyond certificates: the CRLs of a signed-data's `crls` field
//! (RFC 5652 Section 10.2.1) and the signing-time attribute (Section 11.3), read from what
//! OpenSSL 3.0 wrote: `openssl crl2pkcs7 -certfile` over a CRL and its CA certificate, and
//! `openssl cms -sign -nodetach`.

#[path = "cms_common/mod.rs"]
mod common;

use bouncycastle_pkix::cms::{ContentInfo, RevocationInfoChoice};
use common::{PKCS7_WITH_CRL, SIGNED_WITH_SIGNING_TIME};

fn hex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

#[test]
fn the_crls_of_a_signed_data_are_certificate_lists() {
    let der = hex(PKCS7_WITH_CRL);
    let info = ContentInfo::from_ber(&der, &mut []).unwrap();
    let signed_data = info.signed_data().unwrap();
    assert_eq!(signed_data.signers().count(), 0);
    assert_eq!(signed_data.certificates().count(), 1);
    let choices: Vec<_> = signed_data.crls.as_ref().unwrap().iter().map(|c| c.unwrap()).collect();
    assert!(matches!(choices.as_slice(), [RevocationInfoChoice::Crl(_)]));

    let crls: Vec<_> = signed_data.crls().map(|crl| crl.unwrap()).collect();
    assert_eq!(crls.len(), 1);
    let certificate = signed_data.certificates().next().unwrap().unwrap();
    assert_eq!(crls[0].tbs().issuer, certificate.tbs().subject);
    assert_eq!(crls[0].tbs().revoked_certificates().count(), 1);

    // A message with no `crls` field has none.
    let der = hex(SIGNED_WITH_SIGNING_TIME);
    let info = ContentInfo::from_ber(&der, &mut []).unwrap();
    assert_eq!(info.signed_data().unwrap().crls().count(), 0);
}

#[test]
fn the_signing_time_is_read() {
    let der = hex(SIGNED_WITH_SIGNING_TIME);
    let info = ContentInfo::from_ber(&der, &mut []).unwrap();
    let signed_data = info.signed_data().unwrap();
    let signer = signed_data.signers().next().unwrap().unwrap();
    let attributes = signer.signed_attrs.as_ref().unwrap();
    // `openssl cms -cmsout -print` shows "UTCTIME:Dec 10 13:28:35 2026 GMT".
    let time = attributes.signing_time().unwrap().unwrap();
    assert_eq!(time.fields(), (2026, 12, 10, 13, 28, 35));
}
