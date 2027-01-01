//! `AnyKeyVerifierProvider`: the key's type is read from the certificate at run time, and
//! the provider then verifies what a typed provider over that key would, over certificates
//! and CMS messages from OpenSSL 3.0 (ECDSA P-256) and ones made here (ML-DSA, RSA).
#![cfg(all(feature = "ecdsa", feature = "mldsa", feature = "rsa"))]

use bouncycastle_core::traits::{KeyPairGenerator, PublicKey};
use bouncycastle_digest::sha2::{SHA256, SHA384, SHA512};
use bouncycastle_modexp::rsa::rsa_2048::{RSA2048_PKCS1_v1_5_SHA256, SIG_LEN};
use bouncycastle_modexp::rsa::{
    Conventional, RSA2048, RSAPrivateKey, RSASSA_PKCS1_v1_5, RSASSA_PSS,
};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{BitString, Int, UTF8String, oid};
use bouncycastle_pkix::cms::{CMSError, ContentInfo, SignerIdentifier, sign_data_out};
use bouncycastle_pkix::operator::{
    AcceptAsRead, AnyKeyVerifierProvider, ContentSigner, ContentVerifierProvider,
    DeterministicKeySigner, KeySigner, KeyVerifierProvider, OnePassVerifier,
    OnePassVerifierProvider, VerifierPolicy, WithDigest,
};
use bouncycastle_pkix::pem::{self, label};
use bouncycastle_pkix::x509::algorithms::{
    ml_dsa_subject_public_key_info, rsa_pss_subject_public_key_info, rsa_public_key_out,
    rsa_subject_public_key_info,
};
use bouncycastle_pkix::x509::{
    AlgorithmIdentifier, AlgorithmParameters, AttributeTypeAndValue, AttributeValue, Certificate,
    CertificateBuilder, Name, SubjectPublicKeyInfo, Time, Validity, oid as x509_oid,
};
use bouncycastle_pqc::mldsa::{
    MLDSA44, MLDSA44_SIG_LEN, MLDSA44PrivateKey, MLDSA65, MLDSA65_SIG_LEN, MLDSA65PrivateKey,
    MLDSA65PublicKey, MLDSA87, MLDSA87_SIG_LEN, MLDSA87PrivateKey,
};
use bouncycastle_rng::DefaultRNG;

const CONTENT: &[u8] = b"content held outside the message";

/// A self-signed CA certificate, ECDSA P-256 with SHA-256.
const CA: &str = "\
-----BEGIN CERTIFICATE-----
MIIBgDCCASegAwIBAgIUftSC2hnUBiXEfFbEqrXCMBR4DzAwCgYIKoZIzj0EAwIw
FjEUMBIGA1UEAwwLQ1JMIHRlc3QgQ0EwHhcNMjYxMjEwMTMyNzA0WhcNMzYxMjA3
MTMyNzA0WjAWMRQwEgYDVQQDDAtDUkwgdGVzdCBDQTBZMBMGByqGSM49AgEGCCqG
SM49AwEHA0IABC/5iGBpLcCpCCgYFpn3bUSHSrkMMHnNw5Ql7qVhZabJiY/SnQoH
tKhoOdpo45Aqa2LGza/hqz0fnHznzGKIHEujUzBRMB0GA1UdDgQWBBRwlDAwgZ5P
ZsykGjRVvxJwCtTiqjAfBgNVHSMEGDAWgBRwlDAwgZ5PZsykGjRVvxJwCtTiqjAP
BgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0cAMEQCICFiv/vUPuvSXBLa5+5n
4SCs8nnk25BqsfGnrMOg+NsrAiBv7pfXVqlgWNt2M3MEdwtWfF/KCYdRbv04SxNv
lLnPfA==
-----END CERTIFICATE-----
";

/// A certificate the CA issued, for another P-256 key.
const ISSUED: &str = "\
-----BEGIN CERTIFICATE-----
MIIBgTCCASegAwIBAgICNFYwCgYIKoZIzj0EAwIwFjEUMBIGA1UEAwwLQ1JMIHRl
c3QgQ0EwHhcNMjYxMjEwMTM1MzEzWhcNMzYxMjA3MTM1MzEzWjASMRAwDgYDVQQD
DAdyZXZva2VkMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEAUMqbJIBVNuT+AUy
Xak3FLDd7spyta0Nb2pr7En63gYFUQEdnBfjZR0YIj50ljS+qynjl4X1vs3NuixV
aWv6rKNpMGcwJQYDVR0lAQH/BBswGQYIKwYBBQUHAwEGCCsGAQUFBwMCBgMqAwQw
HQYDVR0OBBYEFGZI0knqgho63sP65KBVbAODLLDxMB8GA1UdIwQYMBaAFHCUMDCB
nk9mzKQaNFW/EnAK1OKqMAoGCCqGSM49BAMCA0gAMEUCIQDqkOPkCSs1tH4EnsHP
IPjRihtLzPK9f9pneTiGU3H01AIgU4qBJez8+dyZ2YzFR35pf/FteVdfwn+5EKRM
qLZg75g=
-----END CERTIFICATE-----
";

/// Signed-data over `CONTENT` by the CA's key, carrying the content and the certificate.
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

/// The same, with the content left out.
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

fn der(text: &str, expected: &str) -> Vec<u8> {
    let block = pem::parse(text.as_bytes()).unwrap();
    assert_eq!(block.label(), expected);
    let mut out = vec![0u8; block.decoded_max_len()];
    let len = block.decode_out(&mut out).unwrap();
    out.truncate(len);
    out
}

/// A certificate for `spki` signed by `signer`.
fn certificate<S: ContentSigner>(spki: SubjectPublicKeyInfo<'_>, signer: S) -> Vec<u8> {
    let cn = [AttributeTypeAndValue {
        r#type: x509_oid::ID_AT_COMMON_NAME,
        value: AttributeValue::UTF8String(UTF8String::new("run-time key test")),
    }];
    let mut scratch = [0u8; 64];
    let name = Name::from_rdns(&[&cn], &mut scratch).unwrap();
    let mut der = vec![0u8; 16384];
    let len = CertificateBuilder::new(
        Int::new(&[0x01]).unwrap(),
        name.clone(),
        Validity {
            not_before: Time::new(2026, 1, 1, 0, 0, 0).unwrap(),
            not_after: Time::new(2036, 1, 1, 0, 0, 0).unwrap(),
        },
        name,
        spki,
    )
    .sign_out(signer, &mut der)
    .unwrap();
    der.truncate(len);
    der
}

#[test]
fn openssl_certificates_verify_under_the_issuers_key() {
    let ca = der(CA, label::CERTIFICATE);
    let ca = Certificate::from_der(&ca).unwrap();
    let issued = der(ISSUED, label::CERTIFICATE);
    let issued = Certificate::from_der(&issued).unwrap();

    let provider = AnyKeyVerifierProvider::from_certificate(&ca).unwrap();
    ca.verify_signature(&provider).unwrap();
    issued.verify_signature(&provider).unwrap();
    // The issued certificate's own key signed neither.
    let other = AnyKeyVerifierProvider::from_certificate(&issued).unwrap();
    assert!(matches!(ca.verify_signature(&other), Err(PKIXError::Signature(_))));
    assert!(matches!(issued.verify_signature(&other), Err(PKIXError::Signature(_))));

    // An EC key verifies ECDSA and nothing else.
    for served in [
        x509_oid::ECDSA_WITH_SHA224,
        x509_oid::ECDSA_WITH_SHA256,
        x509_oid::ECDSA_WITH_SHA384,
        x509_oid::ECDSA_WITH_SHA512,
    ] {
        assert!(provider.verifier(&AlgorithmIdentifier::new(served), &[]).is_ok());
    }
    assert!(matches!(
        provider.verifier(&AlgorithmIdentifier::new(x509_oid::ID_ML_DSA_65), &[]),
        Err(PKIXError::AlgorithmMismatch)
    ));

    // The same key checks a value that comes after what is signed, as itself and under
    // the wrappers, and under the same policy.
    fn one_pass<P: OnePassVerifierProvider>(
        provider: &P,
        certificate: &Certificate<'_>,
        value: &[u8],
    ) -> Result<(), PKIXError> {
        let mut verifier = provider.one_pass_verifier(&certificate.signature_algorithm)?;
        let (front, back) = certificate.tbs_raw().split_at(10);
        verifier.do_update(front);
        verifier.do_update(back);
        verifier.do_verify_final(value)
    }
    let value = issued.signature_value.data();
    one_pass(&provider, &issued, value).unwrap();
    one_pass(
        &AcceptAsRead::new(AnyKeyVerifierProvider::from_certificate(&ca).unwrap()),
        &issued,
        value,
    )
    .unwrap();
    one_pass(
        &WithDigest::<SHA256, _>::new(AnyKeyVerifierProvider::from_certificate(&ca).unwrap()),
        &issued,
        value,
    )
    .unwrap();
    assert!(matches!(one_pass(&provider, &issued, &value[1..]), Err(PKIXError::Signature(_))));
    assert!(matches!(one_pass(&other, &issued, value), Err(PKIXError::Signature(_))));
    let ecdsa_sha512 = [x509_oid::ECDSA_WITH_SHA512];
    let policy = VerifierPolicy::new().with_signatures(&ecdsa_sha512);
    let narrowed =
        AnyKeyVerifierProvider::from_certificate(&ca).unwrap().with_policy(policy).unwrap();
    assert_eq!(one_pass(&narrowed, &issued, value), Err(PKIXError::NotAcceptedByPolicy));
    let typed: bouncycastle_ec::ecdsa::ECDSAPublicKey<bouncycastle_ec::P256, SHA256> =
        ca.public_key().unwrap();
    one_pass(&KeyVerifierProvider::new(&typed), &issued, value).unwrap();
    assert!(matches!(
        KeyVerifierProvider::new(&typed)
            .one_pass_verifier(&AlgorithmIdentifier::new(x509_oid::ECDSA_WITH_SHA384)),
        Err(PKIXError::AlgorithmMismatch)
    ));
}

#[test]
fn openssl_signed_data_verifies_with_and_without_its_content() {
    for (text, detached) in [(ATTACHED, false), (DETACHED, true)] {
        let message = der(text, label::CMS);
        let signed = ContentInfo::from_ber(&message, &mut []).unwrap().signed_data().unwrap();
        let signer = signed.signers().next().unwrap().unwrap();
        let found = signed.find_certificate(&signer.sid).unwrap().unwrap();
        let provider = AnyKeyVerifierProvider::from_certificate(&found).unwrap();
        if detached {
            signed.verify_signer_detached(&signer, CONTENT, &provider).unwrap();
            assert_eq!(
                signed.verify_signer_detached(&signer, b"other", &provider),
                Err(CMSError::MessageDigestMismatch)
            );
        } else {
            signed.verify_signer(&signer, &provider).unwrap();
        }
    }
}

/// Signed-data over `CONTENT` by `signer`, named by `certificate`, which it carries.
fn signed_data<S: ContentSigner>(certificate: &Certificate<'_>, signer: S) -> Vec<u8> {
    let sid = SignerIdentifier::from_certificate(certificate);
    let mut out = vec![0u8; 32768];
    let len = sign_data_out(CONTENT, &sid, Some(certificate), signer, &mut out).unwrap();
    out.truncate(len);
    out
}

fn verify_first_signer(message: &[u8]) -> Result<(), CMSError> {
    let signed = ContentInfo::from_ber(message, &mut [])?.signed_data()?;
    let signer = signed.signers().next().unwrap()?;
    let found = signed.find_certificate(&signer.sid)?.unwrap();
    signed.verify_signer(&signer, &AnyKeyVerifierProvider::from_certificate(&found)?)
}

#[test]
fn ml_dsa_keys_verify_with_the_digests_their_parameter_set_allows() {
    let mut rng = DefaultRNG::default();

    let (pk, sk) = MLDSA44PrivateKey::generate(&mut rng).unwrap();
    let encoded = pk.encode();
    let spki = ml_dsa_subject_public_key_info::<MLDSA44, MLDSA44_SIG_LEN>(&encoded).unwrap();
    let cert = certificate(spki, KeySigner::new(&sk, &mut rng).unwrap());
    let cert = Certificate::from_der(&cert).unwrap();
    cert.verify_signature(&AnyKeyVerifierProvider::from_certificate(&cert).unwrap()).unwrap();
    let sha256 = WithDigest::<SHA256, _>::new(KeySigner::new(&sk, &mut rng).unwrap());
    verify_first_signer(&signed_data(&cert, sha256)).unwrap();

    let (pk, sk) = MLDSA65PrivateKey::generate(&mut rng).unwrap();
    let encoded = pk.encode();
    let spki = ml_dsa_subject_public_key_info::<MLDSA65, MLDSA65_SIG_LEN>(&encoded).unwrap();
    let cert = certificate(spki, KeySigner::new(&sk, &mut rng).unwrap());
    let cert = Certificate::from_der(&cert).unwrap();
    cert.verify_signature(&AnyKeyVerifierProvider::from_certificate(&cert).unwrap()).unwrap();
    // SHA-512, the signer's default, and SHA-384 are the parameter set's; SHA-256 is not.
    verify_first_signer(&signed_data(&cert, KeySigner::new(&sk, &mut rng).unwrap())).unwrap();
    let sha384 = WithDigest::<SHA384, _>::new(KeySigner::new(&sk, &mut rng).unwrap());
    let with_sha384 = signed_data(&cert, sha384);
    verify_first_signer(&with_sha384).unwrap();
    let sha256 = WithDigest::<SHA256, _>::new(KeySigner::new(&sk, &mut rng).unwrap());
    let with_sha256 = signed_data(&cert, sha256);
    assert_eq!(verify_first_signer(&with_sha256), Err(CMSError::DigestAlgorithmMismatch));
    // The typed provider expects the algorithm's one digest, and takes another on request.
    let signed = ContentInfo::from_ber(&with_sha384, &mut []).unwrap().signed_data().unwrap();
    let signer = signed.signers().next().unwrap().unwrap();
    let key: MLDSA65PublicKey = cert.public_key().unwrap();
    assert_eq!(
        signed.verify_signer(&signer, &KeyVerifierProvider::new(&key)),
        Err(CMSError::DigestAlgorithmMismatch)
    );
    let expecting_sha384 = WithDigest::<SHA384, _>::new(KeyVerifierProvider::new(&key));
    signed.verify_signer(&signer, &expecting_sha384).unwrap();

    let (pk, sk) = MLDSA87PrivateKey::generate(&mut rng).unwrap();
    let encoded = pk.encode();
    let spki = ml_dsa_subject_public_key_info::<MLDSA87, MLDSA87_SIG_LEN>(&encoded).unwrap();
    let cert = certificate(spki, KeySigner::new(&sk, &mut rng).unwrap());
    let cert = Certificate::from_der(&cert).unwrap();
    cert.verify_signature(&AnyKeyVerifierProvider::from_certificate(&cert).unwrap()).unwrap();
    verify_first_signer(&signed_data(&cert, KeySigner::new(&sk, &mut rng).unwrap())).unwrap();
    let sha384 = WithDigest::<SHA384, _>::new(KeySigner::new(&sk, &mut rng).unwrap());
    assert_eq!(
        verify_first_signer(&signed_data(&cert, sha384)),
        Err(CMSError::DigestAlgorithmMismatch)
    );
}

#[test]
fn an_rsa_key_verifies_each_scheme_its_identifier_allows() {
    type Pkcs1Sha256 = RSA2048_PKCS1_v1_5_SHA256;
    type Pkcs1Sha512 = RSASSA_PKCS1_v1_5<RSA2048, SHA512>;
    type PssSha256 = RSASSA_PSS<RSA2048, SHA256, Conventional>;
    type PssSha384 = RSASSA_PSS<RSA2048, SHA384, Conventional>;
    let mut rng = DefaultRNG::default();
    let (pk, sk) = RSAPrivateKey::<Pkcs1Sha256>::generate(&mut rng).unwrap();
    let sk_sha512: RSAPrivateKey<Pkcs1Sha512> = sk.components().key();
    let sk_pss256: RSAPrivateKey<PssSha256> = sk.components().key();
    let sk_pss384: RSAPrivateKey<PssSha384> = sk.components().key();
    let mut key_der = [0u8; SIG_LEN + 20];
    let len = rsa_public_key_out(pk.components(), &mut key_der).unwrap();
    let key_der = &key_der[..len];

    // Under rsaEncryption the key verifies PKCS #1 v1.5 and PSS alike, whatever the hash.
    let spki = || rsa_subject_public_key_info(key_der).unwrap();
    let provider = AnyKeyVerifierProvider::from_spki(&spki()).unwrap();
    let by_pkcs1 = certificate(spki(), DeterministicKeySigner::new(&sk).unwrap());
    let by_sha512 = certificate(spki(), DeterministicKeySigner::new(&sk_sha512).unwrap());
    let by_pss256 = certificate(spki(), KeySigner::new(&sk_pss256, &mut rng).unwrap());
    let by_pss384 = certificate(spki(), KeySigner::new(&sk_pss384, &mut rng).unwrap());
    for cert in [&by_pkcs1, &by_sha512, &by_pss256, &by_pss384] {
        Certificate::from_der(cert).unwrap().verify_signature(&provider).unwrap();
    }
    // In signed-data, under `sha256WithRSAEncryption` and under PSS.
    let cert = Certificate::from_der(&by_pkcs1).unwrap();
    verify_first_signer(&signed_data(&cert, DeterministicKeySigner::new(&sk).unwrap())).unwrap();
    verify_first_signer(&signed_data(&cert, KeySigner::new(&sk_pss384, &mut rng).unwrap()))
        .unwrap();

    // An id-RSASSA-PSS key limited to SHA-256 verifies that and refuses the rest.
    let limited = rsa_pss_subject_public_key_info::<SHA256, Conventional>(key_der).unwrap();
    let provider = AnyKeyVerifierProvider::from_spki(&limited).unwrap();
    Certificate::from_der(&by_pss256).unwrap().verify_signature(&provider).unwrap();
    for cert in [&by_pkcs1, &by_sha512, &by_pss384] {
        assert_eq!(
            Certificate::from_der(cert).unwrap().verify_signature(&provider),
            Err(PKIXError::AlgorithmMismatch)
        );
    }
}

#[test]
fn keys_that_are_not_supported_are_refused_when_the_provider_is_made() {
    let ca = der(CA, label::CERTIFICATE);
    let ca = Certificate::from_der(&ca).unwrap();
    let spki = &ca.tbs().subject_public_key_info;

    let mut unknown = spki.clone();
    unknown.algorithm.algorithm = oid!("1.2.3.4");
    assert!(matches!(
        AnyKeyVerifierProvider::from_spki(&unknown),
        Err(PKIXError::UnsupportedKeyAlgorithm)
    ));
    let mut other_curve = spki.clone();
    other_curve.algorithm.parameters = Some(AlgorithmParameters::OID(oid!("1.3.132.0.33")));
    assert!(matches!(
        AnyKeyVerifierProvider::from_spki(&other_curve),
        Err(PKIXError::UnsupportedKeyAlgorithm)
    ));
    let mut unnamed = spki.clone();
    unnamed.algorithm.parameters = None;
    assert!(matches!(
        AnyKeyVerifierProvider::from_spki(&unnamed),
        Err(PKIXError::AlgorithmMismatch)
    ));
    // The point is on P-256 and not on P-384.
    let mut wrong_curve = spki.clone();
    wrong_curve.algorithm.parameters = Some(AlgorithmParameters::OID(x509_oid::SECP384R1));
    assert!(AnyKeyVerifierProvider::from_spki(&wrong_curve).is_err());
    // An ML-DSA identifier over octets that are not its key.
    let mut not_ml_dsa = spki.clone();
    not_ml_dsa.algorithm = AlgorithmIdentifier::new(x509_oid::ID_ML_DSA_44);
    assert!(AnyKeyVerifierProvider::from_spki(&not_ml_dsa).is_err());
    // An RSA identifier over octets that are no RSAPublicKey of a served size.
    let mut not_rsa = spki.clone();
    not_rsa.algorithm.algorithm = x509_oid::RSA_ENCRYPTION;
    not_rsa.algorithm.parameters = Some(AlgorithmParameters::Null(bouncycastle_pkix::asn1::Null));
    not_rsa.subject_public_key = BitString::new(0, &[0x30, 0x00]).unwrap();
    assert!(AnyKeyVerifierProvider::from_spki(&not_rsa).is_err());
}

#[test]
fn a_policy_narrows_what_is_accepted() {
    let ca = der(CA, label::CERTIFICATE);
    let ca = Certificate::from_der(&ca).unwrap();
    let provider = || AnyKeyVerifierProvider::from_certificate(&ca).unwrap();

    // As made, and under the policy that says nothing, everything served is accepted.
    ca.verify_signature(&provider()).unwrap();
    ca.verify_signature(&provider().with_policy(VerifierPolicy::new()).unwrap()).unwrap();

    // The key's curve, refused when the policy is given.
    let p384_only = [x509_oid::SECP384R1];
    assert!(matches!(
        provider().with_policy(VerifierPolicy::new().with_curves(&p384_only)),
        Err(PKIXError::NotAcceptedByPolicy)
    ));
    let both_curves = [x509_oid::SECP384R1, x509_oid::SECP256R1];
    let on_curve = provider().with_policy(VerifierPolicy::new().with_curves(&both_curves)).unwrap();
    ca.verify_signature(&on_curve).unwrap();

    // The signature algorithm, refused when a verifier is asked for.
    let sha384_only = [x509_oid::ECDSA_WITH_SHA384, x509_oid::ID_ML_DSA_65];
    let strict =
        provider().with_policy(VerifierPolicy::new().with_signatures(&sha384_only)).unwrap();
    assert_eq!(ca.verify_signature(&strict), Err(PKIXError::NotAcceptedByPolicy));
    let sha256_too = [x509_oid::ECDSA_WITH_SHA384, x509_oid::ECDSA_WITH_SHA256];
    let listed =
        provider().with_policy(VerifierPolicy::new().with_signatures(&sha256_too)).unwrap();
    ca.verify_signature(&listed).unwrap();

    // The same through signed-data.
    let message = der(ATTACHED, label::CMS);
    let signed = ContentInfo::from_ber(&message, &mut []).unwrap().signed_data().unwrap();
    let signer = signed.signers().next().unwrap().unwrap();
    signed.verify_signer(&signer, &listed).unwrap();
    assert_eq!(
        signed.verify_signer(&signer, &strict),
        Err(CMSError::PKIX(PKIXError::NotAcceptedByPolicy))
    );

    // A minimum RSA size says nothing about an EC key, and an RSA key meets it or not.
    ca.verify_signature(
        &provider().with_policy(VerifierPolicy::new().with_min_rsa_bits(4096)).unwrap(),
    )
    .unwrap();
    let mut rng = DefaultRNG::default();
    let (pk, _) = RSAPrivateKey::<RSA2048_PKCS1_v1_5_SHA256>::generate(&mut rng).unwrap();
    let mut key_der = [0u8; SIG_LEN + 20];
    let len = rsa_public_key_out(pk.components(), &mut key_der).unwrap();
    let spki = rsa_subject_public_key_info(&key_der[..len]).unwrap();
    let rsa = || AnyKeyVerifierProvider::from_spki(&spki).unwrap();
    assert!(rsa().with_policy(VerifierPolicy::new().with_min_rsa_bits(2048)).is_ok());
    assert!(matches!(
        rsa().with_policy(VerifierPolicy::new().with_min_rsa_bits(2049)),
        Err(PKIXError::NotAcceptedByPolicy)
    ));
    // A list of curves says nothing about an RSA key.
    assert!(rsa().with_policy(VerifierPolicy::new().with_curves(&p384_only)).is_ok());
}
