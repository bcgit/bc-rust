//! Certificate revocation lists (RFC 5280 Section 5): a CRL OpenSSL 3.0 issued (`openssl ca
//! -gencrl`, one certificate revoked with `-crl_reason keyCompromise`) is read and verified
//! under its CA's certificate, the builder writes the same TBSCertList, and what must be
//! refused is.
#![cfg(all(feature = "alloc", feature = "ecdsa"))]

use bouncycastle_core::traits::{KeyPairGenerator, PublicKey};
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::{ECDSAPrivateKey, ECDSAPublicKey};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{Config, Int, SequenceOf, SliceReader, UTF8String};
use bouncycastle_pkix::operator::{KeySigner, KeyVerifierProvider};
use bouncycastle_pkix::pem::{self, label};
use bouncycastle_pkix::x509::{
    AttributeTypeAndValue, AttributeValue, CRLBuilder, Certificate, CertificateList, Extension,
    Extensions, Name, RevokedCertificate, TBSCertList, Time, Version, oid,
};
use bouncycastle_rng::DefaultRNG;

const OPENSSL_CRL: &str = "\
-----BEGIN X509 CRL-----
MIHzMIGbAgEBMAoGCCqGSM49BAMCMBYxFDASBgNVBAMMC0NSTCB0ZXN0IENBFw0y
NjEyMTAxMzI3MDRaFw0yNzAxMDkxMzI3MDRaMCMwIQICEjQXDTI2MTIxMDEzMjcw
NFowDDAKBgNVHRUEAwoBAaAvMC0wHwYDVR0jBBgwFoAUcJQwMIGeT2bMpBo0Vb8S
cArU4qowCgYDVR0UBAMCAQEwCgYIKoZIzj0EAwIDRwAwRAIgKBm/TQ/HHVs8FRL1
GX3NoMmMCzrqLeq+5EgjHt5W7LICICPV8N8GmwUfbK4xyY5qOQYkrvBD9Xbo0tSx
0+mq8v9/
-----END X509 CRL-----
";

const CA_CERTIFICATE: &str = "\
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

/// `AuthorityKeyIdentifier` with the CA's key identifier, as OpenSSL encoded it.
const AUTHORITY_KEY_IDENTIFIER: [u8; 24] = [
    0x30, 0x16, 0x80, 0x14, 0x70, 0x94, 0x30, 0x30, 0x81, 0x9E, 0x4F, 0x66, 0xCC, 0xA4, 0x1A, 0x34,
    0x55, 0xBF, 0x12, 0x70, 0x0A, 0xD4, 0xE2, 0xAA,
];
/// `CRLNumber` 1.
const CRL_NUMBER: [u8; 3] = [0x02, 0x01, 0x01];
/// `CRLReason` keyCompromise(1).
const KEY_COMPROMISE: [u8; 3] = [0x0A, 0x01, 0x01];
const ID_CE_AUTHORITY_KEY_IDENTIFIER: bouncycastle_pkix::asn1::OID<'static> =
    bouncycastle_pkix::asn1::oid!("2.5.29.35");

fn der(text: &str, expected: &str) -> Vec<u8> {
    let block = pem::parse(text.as_bytes()).unwrap();
    assert_eq!(block.label(), expected);
    let mut out = vec![0u8; block.decoded_max_len()];
    let len = block.decode_out(&mut out).unwrap();
    out.truncate(len);
    out
}

fn ca_key() -> ECDSAPublicKey<P256, SHA256> {
    let ca = der(CA_CERTIFICATE, label::CERTIFICATE);
    let ca = Certificate::from_der(&ca).unwrap();
    let point = ca.tbs().subject_public_key_info.subject_public_key.data();
    ECDSAPublicKey::<P256, SHA256>::from_bytes(point).unwrap()
}

fn name<'s>(cn: &str, scratch: &'s mut [u8]) -> Name<'s> {
    let cn = [AttributeTypeAndValue {
        r#type: oid::ID_AT_COMMON_NAME,
        value: AttributeValue::UTF8String(UTF8String::new(cn)),
    }];
    Name::from_rdns(&[&cn], scratch).unwrap()
}

#[test]
fn an_openssl_crl_is_read_and_verifies_under_its_ca() {
    let crl = der(OPENSSL_CRL, label::X509_CRL);
    let crl = CertificateList::from_der(&crl).unwrap();
    let tbs = crl.tbs();
    assert_eq!(tbs.version, Some(Version::V2));
    assert_eq!(tbs.signature.algorithm, oid::ECDSA_WITH_SHA256);
    let ca = der(CA_CERTIFICATE, label::CERTIFICATE);
    assert_eq!(tbs.issuer, Certificate::from_der(&ca).unwrap().tbs().subject);
    assert_eq!(tbs.this_update.fields(), (2026, 12, 10, 13, 27, 4));
    assert_eq!(tbs.next_update.as_ref().unwrap().fields(), (2027, 1, 9, 13, 27, 4));

    let entries: Vec<_> = tbs.revoked_certificates().map(|entry| entry.unwrap()).collect();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].user_certificate.as_bytes(), &[0x12, 0x34]);
    assert_eq!(entries[0].revocation_date.fields(), (2026, 12, 10, 13, 27, 4));

    // The CRL answers for its signed part.
    assert_eq!(crl.issuer(), &tbs.issuer);
    assert_eq!(crl.this_update(), &tbs.this_update);
    assert_eq!(crl.next_update(), tbs.next_update.as_ref());
    let serial = Int::new(&[0x12, 0x34]).unwrap();
    let found = crl.find_revoked(&serial).unwrap().unwrap();
    assert_eq!(found.user_certificate.as_bytes(), &[0x12, 0x34]);
    assert!(crl.find_revoked(Int::new(&[0x12, 0x35]).unwrap()).unwrap().is_none());
    assert!(crl.find_revoked(0x1234u64).unwrap().is_some());
    assert!(crl.find_revoked(0x1235u64).unwrap().is_none());
    let reason = entries[0].crl_entry_extensions.as_ref().unwrap();
    let reason = reason.get(&oid::ID_CE_CRL_REASONS).unwrap().unwrap();
    assert_eq!(reason.extn_value.as_bytes(), &KEY_COMPROMISE);

    let serial = Int::new(&[0x12, 0x34]).unwrap();
    assert!(tbs.find_revoked(&serial).unwrap().is_some());
    assert!(tbs.find_revoked(Int::new(&[0x12, 0x35]).unwrap()).unwrap().is_none());

    let extensions = tbs.crl_extensions.as_ref().unwrap();
    assert_eq!(extensions.len(), 2);
    let number = extensions.get(&oid::ID_CE_CRL_NUMBER).unwrap().unwrap();
    assert_eq!(number.extn_value.as_bytes(), &CRL_NUMBER);

    crl.verify_signature(&KeyVerifierProvider::new(&ca_key())).unwrap();
}

/// The builder, given what the OpenSSL CRL holds, writes the same TBSCertList octet for
/// octet; the signature, by another key, is another.
#[test]
fn the_builder_writes_the_tbs_cert_list_openssl_wrote() {
    let openssl = der(OPENSSL_CRL, label::X509_CRL);
    let openssl = CertificateList::from_der(&openssl).unwrap();

    let mut name_scratch = [0u8; 64];
    let issuer = name("CRL test CA", &mut name_scratch);
    let issued = Time::new(2026, 12, 10, 13, 27, 4).unwrap();
    let reason = [Extension::new(oid::ID_CE_CRL_REASONS, false, &KEY_COMPROMISE)];
    let mut reason_scratch = [0u8; 32];
    let reason = Extensions::from_slice(&reason, &mut reason_scratch).unwrap();
    let revoked = [RevokedCertificate::new(Int::new(&[0x12, 0x34]).unwrap(), issued.clone())
        .with_extensions(reason)];
    let extensions = [
        Extension::new(ID_CE_AUTHORITY_KEY_IDENTIFIER, false, &AUTHORITY_KEY_IDENTIFIER),
        Extension::new(oid::ID_CE_CRL_NUMBER, false, &CRL_NUMBER),
    ];
    let mut extensions_scratch = [0u8; 96];
    let extensions = Extensions::from_slice(&extensions, &mut extensions_scratch).unwrap();

    let mut rng = DefaultRNG::default();
    let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    let mut out = [0u8; 512];
    let len = CRLBuilder::new(issuer, issued)
        .with_next_update(Time::new(2027, 1, 9, 13, 27, 4).unwrap())
        .with_revoked_certificates(SequenceOf::from_slice(&revoked))
        .with_extensions(extensions)
        .sign_out(KeySigner::new(&sk, &mut rng).unwrap(), &mut out)
        .unwrap();
    let crl = CertificateList::from_der(&out[..len]).unwrap();
    assert_eq!(crl.tbs_raw(), openssl.tbs_raw());
    crl.verify_signature(&KeyVerifierProvider::new(&pk)).unwrap();
    // It is not the CA's signature.
    let error = crl.verify_signature(&KeyVerifierProvider::new(&ca_key()));
    assert!(matches!(error, Err(PKIXError::Signature(_))));
}

#[test]
fn the_version_follows_the_fields() {
    let mut rng = DefaultRNG::default();
    let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    let provider = KeyVerifierProvider::new(&pk);
    let mut name_scratch = [0u8; 64];
    let issuer = name("plain", &mut name_scratch);
    let issued = Time::new(2026, 7, 1, 0, 0, 0).unwrap();

    // Nothing but the issuer and the date: no version, no list, no extensions.
    let mut out = [0u8; 512];
    let builder = CRLBuilder::new(issuer.clone(), issued.clone());
    let len = builder.clone().sign_out(KeySigner::new(&sk, &mut rng).unwrap(), &mut out).unwrap();
    let crl = CertificateList::from_der(&out[..len]).unwrap();
    assert_eq!(crl.tbs().version, None);
    assert!(crl.tbs().next_update.is_none());
    assert!(crl.next_update().is_none());
    assert!(crl.tbs().revoked_certificates.is_none());
    assert_eq!(crl.tbs().revoked_certificates().count(), 0);
    assert!(crl.tbs().crl_extensions.is_none());
    crl.verify_signature(&provider).unwrap();
    // The whole CRL and the signed part report their lengths.
    assert_eq!(crl.encoded_len().unwrap(), len);
    assert_eq!(crl.tbs().encoded_len().unwrap(), crl.tbs_raw().len());
    let mut tbs = vec![0u8; crl.tbs_raw().len()];
    crl.tbs().encode_out(&mut tbs).unwrap();
    assert_eq!(tbs, crl.tbs_raw());
    assert_eq!(crl.tbs().encode().unwrap(), crl.tbs_raw());

    // An empty list given to the builder is left out, as Section 5.1.2.6 requires.
    let mut out = [0u8; 512];
    let len = builder
        .clone()
        .with_revoked_certificates(SequenceOf::from_slice(&[]))
        .sign_out(KeySigner::new(&sk, &mut rng).unwrap(), &mut out)
        .unwrap();
    assert!(CertificateList::from_der(&out[..len]).unwrap().tbs().revoked_certificates.is_none());

    // Entries without extensions leave it v1; one entry extension makes it v2.
    let plain = [
        RevokedCertificate::new(Int::new(&[0x01]).unwrap(), issued.clone()),
        RevokedCertificate::new(Int::new(&[0x02]).unwrap(), issued.clone()),
    ];
    let mut out = [0u8; 512];
    let len = builder
        .clone()
        .with_revoked_certificates(SequenceOf::from_slice(&plain))
        .sign_out(KeySigner::new(&sk, &mut rng).unwrap(), &mut out)
        .unwrap();
    let crl = CertificateList::from_der(&out[..len]).unwrap();
    assert_eq!((crl.tbs().version, crl.tbs().revoked_certificates().count()), (None, 2));
    assert!(crl.tbs().find_revoked(Int::new(&[0x02]).unwrap()).unwrap().is_some());
    assert!(crl.find_revoked(2u64).unwrap().is_some());
    assert!(crl.find_revoked(3u64).unwrap().is_none());
    assert!(crl.find_revoked(Int::small(2)).unwrap().is_some());

    let reason = [Extension::new(oid::ID_CE_CRL_REASONS, false, &KEY_COMPROMISE)];
    let mut reason_scratch = [0u8; 32];
    let reason = Extensions::from_slice(&reason, &mut reason_scratch).unwrap();
    let with_reason = [
        RevokedCertificate::new(Int::new(&[0x01]).unwrap(), issued.clone()),
        RevokedCertificate::new(Int::new(&[0x02]).unwrap(), issued.clone()).with_extensions(reason),
    ];
    let mut out = [0u8; 512];
    let len = builder
        .clone()
        .with_revoked_certificates(SequenceOf::from_slice(&with_reason))
        .sign_out(KeySigner::new(&sk, &mut rng).unwrap(), &mut out)
        .unwrap();
    let crl = CertificateList::from_der(&out[..len]).unwrap();
    assert_eq!(crl.tbs().version, Some(Version::V2));
    crl.verify_signature(&provider).unwrap();

    // An empty issuer is refused, and so is a buffer without the working space; both leave
    // the output zeroized.
    let mut empty_scratch = [0u8; 2];
    let empty = Name::from_rdns(&[], &mut empty_scratch).unwrap();
    let mut out = [0xFFu8; 512];
    let error =
        CRLBuilder::new(empty, issued).sign_out(KeySigner::new(&sk, &mut rng).unwrap(), &mut out);
    assert!(matches!(error, Err(PKIXError::InvalidForCreation(_))));
    assert!(out.iter().all(|b| *b == 0));
    let mut short = vec![0xFFu8; len / 2];
    assert!(builder.sign_out(KeySigner::new(&sk, &mut rng).unwrap(), &mut short).is_err());
    assert!(short.iter().all(|b| *b == 0));
}

#[test]
fn what_breaks_the_profile_is_refused() {
    let good = der(OPENSSL_CRL, label::X509_CRL);
    let ca_key = ca_key();
    let provider = KeyVerifierProvider::new(&ca_key);

    // A changed serial number decodes and does not verify.
    let mut changed = good.clone();
    let at = changed.windows(4).position(|w| w == [0x02, 0x02, 0x12, 0x34]).unwrap();
    changed[at + 3] = 0x35;
    let crl = CertificateList::from_der(&changed).unwrap();
    assert!(matches!(crl.verify_signature(&provider), Err(PKIXError::Signature(_))));

    // The outer signatureAlgorithm made ecdsa-with-SHA384: not the signed one.
    let mut mismatched = good.clone();
    let ecdsa_sha256 = [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
    let at = mismatched.windows(10).rposition(|w| w == ecdsa_sha256).unwrap();
    mismatched[at + 9] = 0x03;
    let crl = CertificateList::from_der(&mismatched).unwrap();
    assert!(matches!(crl.verify_signature(&provider), Err(PKIXError::AlgorithmMismatch)));

    // Version v1(0) or v3(2) written out: "if present, MUST be v2".
    for version in [0x00, 0x02] {
        let mut versioned = good.clone();
        assert_eq!(&versioned[6..9], &[0x02, 0x01, 0x01]);
        versioned[8] = version;
        assert!(matches!(CertificateList::from_der(&versioned), Err(PKIXError::ASN1(_))));
    }

    // Trailing bytes.
    let mut trailing = good.clone();
    trailing.push(0);
    assert!(CertificateList::from_der(&trailing).is_err());

    // A CRL built from parts has no signed bytes to verify over.
    let crl = CertificateList::from_der(&good).unwrap();
    let rebuilt = CertificateList::new(
        crl.tbs().clone(),
        crl.signature_algorithm.clone(),
        crl.signature_value.clone(),
    );
    assert!(matches!(rebuilt.verify_signature(&provider), Err(PKIXError::NoSignedBytes)));
    // Its encoding is the CRL again.
    let mut out = vec![0u8; good.len()];
    assert_eq!(rebuilt.encode_out(&mut out).unwrap(), good.len());
    assert_eq!(out, good);
    assert_eq!(rebuilt.encode().unwrap(), good);
}

/// A TBSCertList with extensions and no version, and one with an empty list, hand-made:
/// both are refused on decode.
#[test]
fn extensions_without_v2_and_an_empty_list_are_refused() {
    let good = der(OPENSSL_CRL, label::X509_CRL);
    // The OpenSSL CRL less its version: SEQUENCE(243) SEQUENCE(155) INTEGER 1 ..., each
    // length three shorter.
    let mut no_version = good.clone();
    no_version.drain(6..9);
    no_version[2] -= 3;
    no_version[5] -= 3;
    assert!(matches!(CertificateList::from_der(&no_version), Err(PKIXError::ASN1(_))));

    // `revokedCertificates` present and empty, in a v1 CRL with nothing else: the list is
    // the SEQUENCE of length zero after thisUpdate.
    let mut rng = DefaultRNG::default();
    let (_, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    let mut name_scratch = [0u8; 64];
    let issuer = name("empty list", &mut name_scratch);
    let issued = Time::new(2026, 7, 1, 0, 0, 0).unwrap();
    let mut out = [0u8; 512];
    let len = CRLBuilder::new(issuer, issued)
        .sign_out(KeySigner::new(&sk, &mut rng).unwrap(), &mut out)
        .unwrap();
    // The signed part alone, which is short enough for a one-octet length.
    let crl = CertificateList::from_der(&out[..len]).unwrap();
    let read = |tbs: &[u8]| SliceReader::new(tbs, &Config::DER).read::<TBSCertList<'_>>().is_ok();
    let mut with_empty = crl.tbs_raw().to_vec();
    assert!(read(&with_empty) && with_empty[1] < 0x7E);
    let time = b"260701000000Z";
    let at = with_empty.windows(time.len()).position(|w| w == time).unwrap() + time.len();
    with_empty.splice(at..at, [0x30, 0x00]);
    with_empty[1] += 2;
    assert!(!read(&with_empty));
}
