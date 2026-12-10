//! The CRL distribution points and issuing distribution point extensions (RFC 5280 Sections
//! 4.2.1.13 and 5.2.5) with `ReasonFlags`: a certificate and a CRL OpenSSL 3.0 wrote are
//! read, the same values built here encode to the same octets, and what the profile forbids
//! is refused.
//!
//! The certificate has two distribution points, the second with reasons and a CRL issuer;
//! the CRL's issuing distribution point is critical, for user certificates only and two
//! reasons.

use bouncycastle_pkix::PkixError;
use bouncycastle_pkix::asn1::{Config, Ia5String, SliceReader, Utf8String, encode_to_slice};
use bouncycastle_pkix::pem::{self, label};
use bouncycastle_pkix::x509::{
    AttributeTypeAndValue, AttributeValue, CRLDistributionPoints, Certificate, CertificateList,
    DistributionPoint, DistributionPointName, GeneralName, GeneralNames, IssuingDistributionPoint,
    Name, ReasonFlags, oid,
};

const CERTIFICATE: &str = "\
-----BEGIN CERTIFICATE-----
MIIB+jCCAaGgAwIBAgICI0UwCgYIKoZIzj0EAwIwFjEUMBIGA1UEAwwLQ1JMIHRl
c3QgQ0EwHhcNMjYxMjEwMTM0NjA3WhcNMjcwMTA5MTM0NjA3WjASMRAwDgYDVQQD
DAdyZXZva2VkMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEAUMqbJIBVNuT+AUy
Xak3FLDd7spyta0Nb2pr7En63gYFUQEdnBfjZR0YIj50ljS+qynjl4X1vs3NuixV
aWv6rKOB4jCB3zCBnAYDVR0fBIGUMIGRMEKgQKA+hh1odHRwOi8vY3JsLmV4YW1w
bGUub3JnL2NhLmNybIYdbGRhcDovL2xkYXAuZXhhbXBsZS5vcmcvY249Q0EwS6Ap
oCeGJWh0dHA6Ly9jcmwuZXhhbXBsZS5vcmcvY29tcHJvbWlzZS5jcmyBAgVgohqk
GDAWMRQwEgYDVQQDDAtDUkwgdGVzdCBDQTAdBgNVHQ4EFgQUZkjSSeqCGjrew/rk
oFVsA4MssPEwHwYDVR0jBBgwFoAUcJQwMIGeT2bMpBo0Vb8ScArU4qowCgYIKoZI
zj0EAwIDRwAwRAIgM+FtWPbU2h0Br8y6vWnpPU6LQlVdg37zMQ0y9QY8xggCIHYC
jLwCXcfQgSnjvc5CTzhTTLaPZoklpSOd+ypZ0GEu
-----END CERTIFICATE-----
";

const CRL: &str = "\
-----BEGIN X509 CRL-----
MIIBCzCBsgIBATAKBggqhkjOPQQDAjAWMRQwEgYDVQQDDAtDUkwgdGVzdCBDQRcN
MjYxMjEwMTM0NjA3WhcNMjcwMTA5MTM0NjA3WjAjMCECAhI0Fw0yNjEyMTAxMzI3
MDRaMAwwCgYDVR0VBAMKAQGgRjBEMDYGA1UdHAEB/wQsMCqgIaAfhh1odHRwOi8v
Y3JsLmV4YW1wbGUub3JnL2NhLmNybIEB/4MCBWAwCgYDVR0UBAMCAQIwCgYIKoZI
zj0EAwIDSAAwRQIgdv4FiwzboWD3Mnq7qn48b73Lrkn3EoEVx9a6gkCBdMkCIQDT
fg+gfnke7mO1vpdHX6Qq4hz8KH6FXluVQXsTY8XoDg==
-----END X509 CRL-----
";

const CA_CRL: &str = "http://crl.example.org/ca.crl";
const CA_LDAP: &str = "ldap://ldap.example.org/cn=CA";
const COMPROMISE_CRL: &str = "http://crl.example.org/compromise.crl";

fn der(text: &str, expected: &str) -> Vec<u8> {
    let block = pem::parse(text.as_bytes()).unwrap();
    assert_eq!(block.label(), expected);
    let mut out = vec![0u8; block.decoded_max_len()];
    let len = block.decode_out(&mut out).unwrap();
    out.truncate(len);
    out
}

fn uri(text: &str) -> GeneralName<'_> {
    GeneralName::UniformResourceIdentifier(Ia5String::new(text).unwrap())
}

fn uris(point: &DistributionPoint<'_>) -> Vec<String> {
    point
        .full_names()
        .map(|name| match name.unwrap() {
            GeneralName::UniformResourceIdentifier(uri) => uri.as_str().to_owned(),
            other => panic!("not a URI: {other:?}"),
        })
        .collect()
}

#[test]
fn an_openssl_certificates_distribution_points_are_read() {
    let certificate = der(CERTIFICATE, label::CERTIFICATE);
    let certificate = Certificate::from_der(&certificate).unwrap();
    let extensions = certificate.tbs().extensions.as_ref().unwrap();
    let extension = extensions.get(&oid::ID_CE_CRL_DISTRIBUTION_POINTS).unwrap().unwrap();
    assert!(!extension.critical);
    let points = extensions.crl_distribution_points().unwrap().unwrap();
    let points: Vec<_> = points.iter().map(|point| point.unwrap()).collect();
    assert_eq!(points.len(), 2);

    assert_eq!(uris(&points[0]), [CA_CRL, CA_LDAP]);
    assert!(points[0].reasons.is_none() && points[0].crl_issuer.is_none());

    assert_eq!(uris(&points[1]), [COMPROMISE_CRL]);
    let reasons = points[1].reasons.as_ref().unwrap();
    assert_eq!(reasons.bits(), ReasonFlags::keyCompromise | ReasonFlags::cACompromise);
    assert!(reasons.has(ReasonFlags::keyCompromise) && !reasons.has(ReasonFlags::superseded));
    let issuers: Vec<_> =
        points[1].crl_issuer.as_ref().unwrap().iter().map(|name| name.unwrap()).collect();
    // The CRL issuer is the certificate's issuer, by its directory name.
    assert_eq!(issuers, [GeneralName::DirectoryName(certificate.tbs().issuer.clone())]);

    // A certificate has no issuing distribution point.
    assert!(extensions.issuing_distribution_point().unwrap().is_none());
}

#[test]
fn an_openssl_crls_issuing_distribution_point_is_read() {
    let crl = der(CRL, label::X509_CRL);
    let crl = CertificateList::from_der(&crl).unwrap();
    let extensions = crl.tbs().crl_extensions.as_ref().unwrap();
    let extension = extensions.get(&oid::ID_CE_ISSUING_DISTRIBUTION_POINT).unwrap().unwrap();
    assert!(extension.critical);
    let point = extensions.issuing_distribution_point().unwrap().unwrap();
    let Some(DistributionPointName::FullName(names)) = &point.distribution_point else {
        panic!("a fullName");
    };
    let names: Vec<_> = names.iter().map(|name| name.unwrap()).collect();
    assert_eq!(names, [uri(CA_CRL)]);
    assert!(point.only_contains_user_certs);
    assert!(!point.only_contains_ca_certs && !point.indirect_crl);
    assert!(!point.only_contains_attribute_certs);
    let reasons = point.only_some_reasons.as_ref().unwrap();
    assert_eq!(reasons.bits(), ReasonFlags::keyCompromise | ReasonFlags::cACompromise);
    assert!(extensions.crl_distribution_points().unwrap().is_none());
}

/// The same values built here are the octets OpenSSL wrote.
#[test]
fn built_values_encode_as_openssl_encoded_them() {
    let certificate = der(CERTIFICATE, label::CERTIFICATE);
    let certificate = Certificate::from_der(&certificate).unwrap();
    let extensions = certificate.tbs().extensions.as_ref().unwrap();
    let openssl = extensions.get(&oid::ID_CE_CRL_DISTRIBUTION_POINTS).unwrap().unwrap();

    let cn = [AttributeTypeAndValue {
        r#type: oid::ID_AT_COMMON_NAME,
        value: AttributeValue::Utf8String(Utf8String::new("CRL test CA")),
    }];
    let mut name_scratch = [0u8; 64];
    let issuer = Name::from_rdns(&[&cn], &mut name_scratch).unwrap();

    let first = [uri(CA_CRL), uri(CA_LDAP)];
    let second = [uri(COMPROMISE_CRL)];
    let crl_issuer = [GeneralName::DirectoryName(issuer)];
    let mut reason_bits = [0u8; 2];
    let reasons = ReasonFlags::keyCompromise | ReasonFlags::cACompromise;
    let points = [
        DistributionPoint::from_full_name(GeneralNames::from_slice(&first)),
        DistributionPoint {
            distribution_point: Some(DistributionPointName::FullName(GeneralNames::from_slice(
                &second,
            ))),
            reasons: Some(ReasonFlags::from_bits(reasons, &mut reason_bits).unwrap()),
            crl_issuer: Some(GeneralNames::from_slice(&crl_issuer)),
        },
    ];
    let mut scratch = [0u8; 256];
    let extension =
        CRLDistributionPoints::from_slice(&points).to_extension(false, &mut scratch).unwrap();
    assert_eq!(extension, openssl);

    let crl = der(CRL, label::X509_CRL);
    let crl = CertificateList::from_der(&crl).unwrap();
    let extensions = crl.tbs().crl_extensions.as_ref().unwrap();
    let openssl = extensions.get(&oid::ID_CE_ISSUING_DISTRIBUTION_POINT).unwrap().unwrap();
    let names = [uri(CA_CRL)];
    let mut reason_bits = [0u8; 2];
    let mut point = IssuingDistributionPoint::new(DistributionPointName::FullName(
        GeneralNames::from_slice(&names),
    ));
    point.only_contains_user_certs = true;
    point.only_some_reasons = Some(ReasonFlags::from_bits(reasons, &mut reason_bits).unwrap());
    let mut scratch = [0u8; 128];
    assert_eq!(point.to_extension(true, &mut scratch).unwrap(), openssl);
}

#[test]
fn reason_flags_are_masks_in_shortest_der() {
    // The constants are the bits as encoded, which are Bouncy Castle Java's values.
    let named = [
        ReasonFlags::unused,
        ReasonFlags::keyCompromise,
        ReasonFlags::cACompromise,
        ReasonFlags::affiliationChanged,
        ReasonFlags::superseded,
        ReasonFlags::cessationOfOperation,
        ReasonFlags::certificateHold,
        ReasonFlags::privilegeWithdrawn,
        ReasonFlags::aACompromise,
    ];
    assert_eq!(named, [0x80, 0x40, 0x20, 0x10, 0x08, 0x04, 0x02, 0x01, 0x8000]);
    assert_eq!(named.iter().fold(0, |all, bit| all | bit), ReasonFlags::ALL);

    for selection in 0..(1u16 << named.len()) {
        let mask = (0..named.len())
            .filter(|i| selection & (1 << i) != 0)
            .fold(0, |mask, i| mask | named[i]);
        let mut bits = [0u8; 2];
        let flags = ReasonFlags::from_bits(mask, &mut bits).unwrap();
        assert_eq!(flags.bits(), mask, "{mask:#x}");
        for bit in named {
            assert_eq!(flags.has(bit), mask & bit != 0);
        }
        let mut out = [0u8; 8];
        let encoded = encode_to_slice(&flags, &mut out).unwrap();
        let [first, second] = mask.to_le_bytes();
        let expected: &[u8] = match (first, second) {
            (0, 0) => &[0x03, 0x01, 0x00],
            (_, 0) => &[0x03, 0x02, first.trailing_zeros() as u8, first],
            _ => &[0x03, 0x03, 0x07, first, second],
        };
        assert_eq!(encoded, expected, "{mask:#x}");
        let back: ReasonFlags<'_> = SliceReader::new(encoded, &Config::DER).read().unwrap();
        assert_eq!(back, flags);
    }
    // keyCompromise and cACompromise are 05 60, as OpenSSL wrote them.
    let mut bits = [0u8; 2];
    let flags =
        ReasonFlags::from_bits(ReasonFlags::keyCompromise | ReasonFlags::cACompromise, &mut bits)
            .unwrap();
    assert_eq!(flags.0.as_bit_string().data(), &[0x60]);
    assert_eq!(flags.0.as_bit_string().unused_bits(), 5);

    for stray in [0x0100u16, 0x4000] {
        let mut bits = [0u8; 2];
        assert!(matches!(
            ReasonFlags::from_bits(stray, &mut bits),
            Err(PkixError::InvalidForCreation(_))
        ));
    }
}

fn read_point(der: &[u8]) -> Result<DistributionPoint<'_>, bouncycastle_pkix::asn1::Error> {
    SliceReader::new(der, &Config::DER).read()
}

fn read_idp(der: &[u8]) -> Result<IssuingDistributionPoint<'_>, bouncycastle_pkix::asn1::Error> {
    SliceReader::new(der, &Config::DER).read()
}

#[test]
fn what_the_profile_forbids_is_refused() {
    // Only the reasons field: SEQUENCE { [1] 05 60 }.
    assert!(read_point(&[0x30, 0x04, 0x81, 0x02, 0x05, 0x60]).is_err());
    // And it cannot be encoded.
    let mut bits = [0u8; 2];
    let only_reasons = DistributionPoint {
        distribution_point: None,
        reasons: Some(ReasonFlags::from_bits(ReasonFlags::superseded, &mut bits).unwrap()),
        crl_issuer: None,
    };
    let mut out = [0u8; 32];
    assert!(encode_to_slice(&only_reasons, &mut out).is_err());
    // No distribution points at all: SEQUENCE {}.
    let empty = SliceReader::new(&[0x30, 0x00], &Config::DER).read::<CRLDistributionPoints<'_>>();
    assert!(empty.is_err());

    // The empty sequence, which "Conforming CRLs issuers MUST NOT issue".
    assert!(read_idp(&[0x30, 0x00]).is_err());
    // onlyContainsUserCerts alone is a value; with onlyContainsCACerts it is not.
    assert!(read_idp(&[0x30, 0x03, 0x81, 0x01, 0xFF]).unwrap().only_contains_user_certs);
    assert!(read_idp(&[0x30, 0x06, 0x81, 0x01, 0xFF, 0x82, 0x01, 0xFF]).is_err());
    // indirectCRL alone is a value.
    assert!(read_idp(&[0x30, 0x03, 0x84, 0x01, 0xFF]).unwrap().indirect_crl);
    // A DEFAULT FALSE written out is not DER.
    assert!(read_idp(&[0x30, 0x06, 0x81, 0x01, 0x00, 0x84, 0x01, 0xFF]).is_err());

    let names = [uri(CA_CRL)];
    let mut both = IssuingDistributionPoint::new(DistributionPointName::FullName(
        GeneralNames::from_slice(&names),
    ));
    both.only_contains_user_certs = true;
    both.only_contains_attribute_certs = true;
    let mut scratch = [0u8; 128];
    assert!(both.to_extension(true, &mut scratch).is_err());
}

/// The alternatives of `GeneralName`, typed and not.
#[test]
fn general_names_round_trip() {
    let cases: [(&[u8], &str); 8] = [
        (&[0x81, 0x03, b'a', b'@', b'b'], "Rfc822Name"),
        (&[0x82, 0x03, b'a', b'.', b'b'], "DnsName"),
        (&[0xA4, 0x02, 0x30, 0x00], "DirectoryName"),
        (&[0x86, 0x03, b'x', b':', b'y'], "UniformResourceIdentifier"),
        (&[0x87, 0x04, 192, 0, 2, 1], "IpAddress"),
        (&[0x88, 0x03, 0x2A, 0x03, 0x04], "RegisteredId"),
        // otherName [0] { OID 1.2.3.4, [0] EXPLICIT NULL }.
        (&[0xA0, 0x09, 0x06, 0x03, 0x2A, 0x03, 0x04, 0xA0, 0x02, 0x05, 0x00], "OtherName"),
        // x400Address [3] {}: kept as encoded.
        (&[0xA3, 0x00], "Unknown"),
    ];
    for (der, variant) in cases {
        let name: GeneralName<'_> = SliceReader::new(der, &Config::DER).read().unwrap();
        assert!(format!("{name:?}").starts_with(variant), "{name:?}");
        let mut out = [0u8; 16];
        assert_eq!(encode_to_slice(&name, &mut out).unwrap(), der);
    }
    // A name that is not IA5 is refused.
    let not_ia5: Result<GeneralName<'_>, _> =
        SliceReader::new(&[0x82, 0x01, 0xE9], &Config::DER).read();
    assert!(not_ia5.is_err());
    // No names is not a GeneralNames.
    assert!(SliceReader::new(&[0x30, 0x00], &Config::DER).read::<GeneralNames<'_>>().is_err());
}
