//! `SignedData::verify_signer` and `verify_signer_detached` over two messages OpenSSL 3.0
//! signed with an ECDSA P-256 key and SHA-256, one carrying its content and one not, with
//! the key read from the certificate in the message and the digest taken from the key's
//! algorithm.
#![cfg(feature = "ecdsa")]

use bouncycastle_digest::sha2::{SHA256, SHA384};
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::ECDSAPublicKey;
use bouncycastle_pkix::cms::{CMSError, ContentInfo};
use bouncycastle_pkix::operator::{KeyVerifierProvider, WithDigest};
use bouncycastle_pkix::pem::{self, label};

const CONTENT: &[u8] = b"content held outside the message";

const DETACHED: &str = "\
-----BEGIN CMS-----
MIIDPgYJKoZIhvcNAQcCoIIDLzCCAysCAQExDTALBglghkgBZQMEAgEwCwYJKoZI
hvcNAQcBoIIBhDCCAYAwggEnoAMCAQICFH7UgtoZ1AYlxHxWxKq1wjAUeA8wMAoG
CCqGSM49BAMCMBYxFDASBgNVBAMMC0NSTCB0ZXN0IENBMB4XDTI2MTIxMDEzMjcw
NFoXDTM2MTIwNzEzMjcwNFowFjEUMBIGA1UEAwwLQ1JMIHRlc3QgQ0EwWTATBgcq
hkjOPQIBBggqhkjOPQMBBwNCAAQv+YhgaS3AqQgoGBaZ921Eh0q5DDB5zcOUJe6l
YWWmyYmP0p0KB7SoaDnaaOOQKmtixs2v4as9H5x858xiiBxLo1MwUTAdBgNVHQ4E
FgQUcJQwMIGeT2bMpBo0Vb8ScArU4qowHwYDVR0jBBgwFoAUcJQwMIGeT2bMpBo0
Vb8ScArU4qowDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNHADBEAiAhYr/7
1D7r0lwS2ufuZ+EgrPJ55NuQarHxp6zDoPjbKwIgb+6X11apYFjbdjNzBHcLVnxf
ygmHUW79OEsTb5S5z3wxggGAMIIBfAIBATAuMBYxFDASBgNVBAMMC0NSTCB0ZXN0
IENBAhR+1ILaGdQGJcR8VsSqtcIwFHgPMDALBglghkgBZQMEAgGggeQwGAYJKoZI
hvcNAQkDMQsGCSqGSIb3DQEHATAcBgkqhkiG9w0BCQUxDxcNMjYxMjEwMTM1MzIx
WjAvBgkqhkiG9w0BCQQxIgQgXhRi2fiV9oiE5EQKU5KIIM2C1uyHSWCSuDJ/17Xk
4tUweQYJKoZIhvcNAQkPMWwwajALBglghkgBZQMEASowCwYJYIZIAWUDBAEWMAsG
CWCGSAFlAwQBAjAKBggqhkiG9w0DBzAOBggqhkiG9w0DAgICAIAwDQYIKoZIhvcN
AwICAUAwBwYFKw4DAgcwDQYIKoZIhvcNAwICASgwCgYIKoZIzj0EAwIERzBFAiEA
48rrvXmDH3Gl8QLHj2hSYyN8RSwhlYuNSjyxM9C5jmECICgY1jDk7zeWDzqApd4G
ivBS3W9dd4gN80Jtz2/HLJ+R
-----END CMS-----
";

const ATTACHED: &str = "\
-----BEGIN CMS-----
MIIDYwYJKoZIhvcNAQcCoIIDVDCCA1ACAQExDTALBglghkgBZQMEAgEwLwYJKoZI
hvcNAQcBoCIEIGNvbnRlbnQgaGVsZCBvdXRzaWRlIHRoZSBtZXNzYWdloIIBhDCC
AYAwggEnoAMCAQICFH7UgtoZ1AYlxHxWxKq1wjAUeA8wMAoGCCqGSM49BAMCMBYx
FDASBgNVBAMMC0NSTCB0ZXN0IENBMB4XDTI2MTIxMDEzMjcwNFoXDTM2MTIwNzEz
MjcwNFowFjEUMBIGA1UEAwwLQ1JMIHRlc3QgQ0EwWTATBgcqhkjOPQIBBggqhkjO
PQMBBwNCAAQv+YhgaS3AqQgoGBaZ921Eh0q5DDB5zcOUJe6lYWWmyYmP0p0KB7So
aDnaaOOQKmtixs2v4as9H5x858xiiBxLo1MwUTAdBgNVHQ4EFgQUcJQwMIGeT2bM
pBo0Vb8ScArU4qowHwYDVR0jBBgwFoAUcJQwMIGeT2bMpBo0Vb8ScArU4qowDwYD
VR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNHADBEAiAhYr/71D7r0lwS2ufuZ+Eg
rPJ55NuQarHxp6zDoPjbKwIgb+6X11apYFjbdjNzBHcLVnxfygmHUW79OEsTb5S5
z3wxggGBMIIBfQIBATAuMBYxFDASBgNVBAMMC0NSTCB0ZXN0IENBAhR+1ILaGdQG
JcR8VsSqtcIwFHgPMDALBglghkgBZQMEAgGggeQwGAYJKoZIhvcNAQkDMQsGCSqG
SIb3DQEHATAcBgkqhkiG9w0BCQUxDxcNMjYxMjEwMTM1MzIxWjAvBgkqhkiG9w0B
CQQxIgQgXhRi2fiV9oiE5EQKU5KIIM2C1uyHSWCSuDJ/17Xk4tUweQYJKoZIhvcN
AQkPMWwwajALBglghkgBZQMEASowCwYJYIZIAWUDBAEWMAsGCWCGSAFlAwQBAjAK
BggqhkiG9w0DBzAOBggqhkiG9w0DAgICAIAwDQYIKoZIhvcNAwICAUAwBwYFKw4D
AgcwDQYIKoZIhvcNAwICASgwCgYIKoZIzj0EAwIESDBGAiEAh/CYXU40TFkATk6p
mfS1NAv9fKc4oejji7JDeCQouR4CIQCJo9aavpeKDoksjP8HFk8qMBsM9xrfquR0
DAJz7Z8COg==
-----END CMS-----
";

fn der(text: &str, expected: &str) -> Vec<u8> {
    let block = pem::parse(text.as_bytes()).unwrap();
    assert_eq!(block.label(), expected);
    let mut out = vec![0u8; block.decoded_max_len()];
    let len = block.decode_out(&mut out).unwrap();
    out.truncate(len);
    out
}

#[test]
fn encapsulated_content_is_verified_from_the_message() {
    let message = der(ATTACHED, label::CMS);
    let signed = ContentInfo::from_ber(&message, &mut []).unwrap().signed_data().unwrap();
    assert_eq!(signed.content(), Some(CONTENT));
    let signer = signed.signers().next().unwrap().unwrap();
    let certificate = signed.find_certificate(&signer.sid).unwrap().unwrap();
    let key: ECDSAPublicKey<P256, SHA256> = certificate.public_key().unwrap();
    let provider = KeyVerifierProvider::new(&key);

    // The digest is the key's algorithm's, SHA-256, which is the signer's.
    signed.verify_signer(&signer, &provider).unwrap();
    // Asked to expect another, the signer's is refused.
    let sha384 = WithDigest::<SHA384, _>::new(KeyVerifierProvider::new(&key));
    assert_eq!(signed.verify_signer(&signer, &sha384), Err(CMSError::DigestAlgorithmMismatch));
    // The explicit form on the signer is unchanged.
    let content_type = &signed.encap_content_info.e_content_type;
    signer.verify::<SHA256, _>(content_type, CONTENT, &provider).unwrap();
    // The message's own content is the content: other content is not taken in its place.
    assert_eq!(
        signed.verify_signer_detached(&signer, CONTENT, &provider),
        Err(CMSError::ContentNotDetached)
    );
}

#[test]
fn external_content_is_verified_from_the_caller() {
    let message = der(DETACHED, label::CMS);
    let signed = ContentInfo::from_ber(&message, &mut []).unwrap().signed_data().unwrap();
    assert_eq!(signed.content(), None);
    let signer = signed.signers().next().unwrap().unwrap();
    let certificate = signed.find_certificate(&signer.sid).unwrap().unwrap();
    let key: ECDSAPublicKey<P256, SHA256> =
        certificate.tbs().subject_public_key_info.public_key().unwrap();
    let provider = KeyVerifierProvider::new(&key);

    signed.verify_signer_detached(&signer, CONTENT, &provider).unwrap();
    assert_eq!(
        signed.verify_signer_detached(&signer, b"other content", &provider),
        Err(CMSError::MessageDigestMismatch)
    );
    assert_eq!(signed.verify_signer(&signer, &provider), Err(CMSError::NoEncapsulatedContent));
}
