//! The RFC 5280 extensions of Sections 4.2.1, 4.2.2 and 5.2 and the `GeneralName` forms: a
//! certificate and a CRL OpenSSL 3.0 wrote with every one of them are read, the same values
//! built here encode to the same octets, and what the profile forbids is refused.
#![cfg(feature = "alloc")]

use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{
    Any, IA5String, Int, OID, OctetString, PrintableString, SetOf, UTF8String, VisibleString,
    encode_to_slice, oid,
};
use bouncycastle_pkix::pem::{self, label};
use bouncycastle_pkix::x509::oid as x509_oid;
use bouncycastle_pkix::x509::{
    AccessDescription, AnotherName, Attribute, AttributeTypeAndValue, AttributeValue,
    AuthorityInfoAccess, AuthorityKeyIdentifier, CRLDistributionPoints, CRLNumber, Certificate,
    CertificateList, CertificatePolicies, DirectoryString, DisplayText, DistributionPoint,
    EDIPartyName, Extension, Extensions, GeneralName, GeneralNames, GeneralSubtree,
    GeneralSubtrees, Name, NameConstraints, NoticeReference, PolicyConstraints, PolicyInformation,
    PolicyMapping, PolicyMappings, PolicyQualifierInfo, SubjectDirectoryAttributes,
    SubjectInfoAccess, UserNotice,
};

const CERTIFICATE: &str = "-----BEGIN CERTIFICATE-----
MIIEmzCCBEKgAwIBAgICEAEwCgYIKoZIzj0EAwIwHDEaMBgGA1UEAwwRRXh0ZW5z
aW9uIHRlc3QgQ0EwHhcNMjYxMjEwMTcyMjE3WhcNMzYxMjA3MTcyMjE3WjASMRAw
DgYDVQQDDAdzdWJqZWN0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEZ02iqpKb
dTa3aCtUmNxtZr9AMq5VwqpIsY5MzNNJMA0oKd0rC77rRFJdP4s+RUUgr1e82dsK
Pb7GATJ7wXgyC6OCA3wwggN4MFcGA1UdIwRQME6AFKkaFV/92Q1b/nZURGVpc8AO
XXLFoSCkHjAcMRowGAYDVQQDDBFFeHRlbnNpb24gdGVzdCBDQYIUHb1bsDIruxAt
aICHpHg+6COU8sowHQYDVR0OBBYEFMnYHjMbBD2nb3CnVLi+z8Ao4/+VMH8GA1Ud
IAR4MHYwbAYDKgMEMGUwIgYIKwYBBQUHAgEWFmh0dHA6Ly9leGFtcGxlLm9yZy9j
cHMwPwYIKwYBBQUHAgIwMzAVGgtFeGFtcGxlIE9yZzAGAgEBAgECDBpSZWxpZWQg
b24gYXQgeW91ciBvd24gcmlzazAGBgRVHSAAMCEGA1UdIQQaMBgwCgYDKgMEBgMq
AwUwCgYDKgMGBgMqAwcwgaIGA1UdEQEB/wSBlzCBlIETc3ViamVjdEBleGFtcGxl
Lm9yZ4IPd3d3LmV4YW1wbGUub3JnhhdodHRwOi8vd3d3LmV4YW1wbGUub3JnL4cE
wAACAYcQIAENuAAAAAAAAAAAAAAAAYgDKgMEpBQwEjEQMA4GA1UECgwHRXhhbXBs
ZaAgBgorBgEEAYI3FAIDoBIMEHVzZXJAZXhhbXBsZS5vcmcwMQYDVR0SBCowKIEO
Y2FAZXhhbXBsZS5vcmeGFmh0dHA6Ly9jYS5leGFtcGxlLm9yZy8wGwYDVR0JBBQw
EjAQBggrBgEFBQcJBDEEEwJBVTBUBgNVHR4BAf8ESjBIoCgwDoIMLmV4YW1wbGUu
b3JnMBakFDASMRAwDgYDVQQKDAdFeGFtcGxloRwwCocICgAAAP8AAAAwDoEMLmJh
ZC5leGFtcGxlMBIGA1UdJAEB/wQIMAaAAQKBAQAwDQYDVR02AQH/BAMCAQMwMQYD
VR0uBCowKDAmoCSgIoYgaHR0cDovL2NybC5leGFtcGxlLm9yZy9kZWx0YS5jcmww
XgYIKwYBBQUHAQEEUjBQMCQGCCsGAQUFBzABhhhodHRwOi8vb2NzcC5leGFtcGxl
Lm9yZy8wKAYIKwYBBQUHMAKGHGh0dHA6Ly9jYS5leGFtcGxlLm9yZy9jYS5jZXIw
WQYIKwYBBQUHAQsETTBLMCQGCCsGAQUFBzAFhhhodHRwOi8vcmVwby5leGFtcGxl
Lm9yZy8wIwYIKwYBBQUHMAOGF2h0dHA6Ly90c2EuZXhhbXBsZS5vcmcvMAoGCCqG
SM49BAMCA0cAMEQCIEjZQwtiz4IKHGS27u+fNRQCMBVHnpKwFSnB4mgbRjDmAiBw
VEzpKkHvlAJsIqSbFJ4D6+mzCbmYIwK3zUPrKTy1xA==
-----END CERTIFICATE-----
";

const CRL: &str = "-----BEGIN X509 CRL-----
MIIBgTCCASgCAQEwCgYIKoZIzj0EAwIwHDEaMBgGA1UEAwwRRXh0ZW5zaW9uIHRl
c3QgQ0EXDTI2MTIxMDE3MTcwMFoXDTI3MDEwOTE3MTcwMFqggdowgdcwHwYDVR0j
BBgwFoAUqRoVX/3ZDVv+dlREZWlzwA5dcsUwGQYDVR0SBBIwEIEOY2FAZXhhbXBs
ZS5vcmcwDQYDVR0bAQH/BAMCAQcwMQYDVR0uBCowKDAmoCSgIoYgaHR0cDovL2Ny
bC5leGFtcGxlLm9yZy9kZWx0YS5jcmwwOAYIKwYBBQUHAQEELDAqMCgGCCsGAQUF
BzAChhxodHRwOi8vY2EuZXhhbXBsZS5vcmcvY2EuY2VyMB0GA1UdFAQWAhQBAgME
BQYHCAkKCwwNDg8QERITFDAKBggqhkjOPQQDAgNHADBEAiBQMP5n8x+7Dfgs1hXu
XZi/BGdtX1gtEc80HAhp/DvgRwIgbhGnRMhVp2xYRTdSM5P0raulemAeg/WpcVWD
Vf4rZ/8=
-----END X509 CRL-----
";

const AUTHORITY_KEY: [u8; 20] = [
    0xA9, 0x1A, 0x15, 0x5F, 0xFD, 0xD9, 0x0D, 0x5B, 0xFE, 0x76, 0x54, 0x44, 0x65, 0x69, 0x73, 0xC0,
    0x0E, 0x5D, 0x72, 0xC5,
];
const AUTHORITY_SERIAL: [u8; 20] = [
    0x1D, 0xBD, 0x5B, 0xB0, 0x32, 0x2B, 0xBB, 0x10, 0x2D, 0x68, 0x80, 0x87, 0xA4, 0x78, 0x3E, 0xE8,
    0x23, 0x94, 0xF2, 0xCA,
];
const SUBJECT_KEY: [u8; 20] = [
    0xC9, 0xD8, 0x1E, 0x33, 0x1B, 0x04, 0x3D, 0xA7, 0x6F, 0x70, 0xA7, 0x54, 0xB8, 0xBE, 0xCF, 0xC0,
    0x28, 0xE3, 0xFF, 0x95,
];
const IPV4: [u8; 4] = [192, 0, 2, 1];
const IPV6: [u8; 16] = [0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
const IPV4_SUBNET: [u8; 8] = [10, 0, 0, 0, 255, 0, 0, 0];
const CRL_NUMBER: [u8; 20] =
    [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20];

const POLICY: OID<'static> = oid!("1.2.3.4");
const UPN: OID<'static> = oid!("1.3.6.1.4.1.311.20.2.3");
const COUNTRY_OF_CITIZENSHIP: OID<'static> = oid!("1.3.6.1.5.5.7.9.4");

fn der(text: &str, expected: &str) -> Vec<u8> {
    let block = pem::parse(text.as_bytes()).unwrap();
    assert_eq!(block.label(), expected);
    let mut out = vec![0u8; block.decoded_max_len()];
    let len = block.decode_out(&mut out).unwrap();
    out.truncate(len);
    out
}

fn ia5(text: &str) -> IA5String<'_> {
    IA5String::new(text).unwrap()
}

fn uri(text: &str) -> GeneralName<'_> {
    GeneralName::UniformResourceIdentifier(ia5(text))
}

fn email(text: &str) -> GeneralName<'_> {
    GeneralName::RFC822Name(ia5(text))
}

/// , the directory name the certificate uses twice.
fn example(scratch: &mut [u8]) -> Name<'_> {
    let o = [AttributeTypeAndValue {
        r#type: x509_oid::ID_AT_ORGANIZATION_NAME,
        value: AttributeValue::UTF8String(UTF8String::new("Example")),
    }];
    Name::from_rdns(&[&o], scratch).unwrap()
}

fn all<T, E: core::fmt::Debug>(items: impl Iterator<Item = Result<T, E>>) -> Vec<T> {
    items.map(|item| item.unwrap()).collect()
}

/// The extension OpenSSL wrote under uid=1000(dgh) gid=1000(dgh) groups=1000(dgh),4(adm),24(cdrom),27(sudo),30(dip),46(plugdev),122(lpadmin),135(lxd),136(sambashare),137(vboxusers),138(docker).
fn written<'a>(extensions: &Extensions<'a>, id: &OID<'_>) -> Extension<'a> {
    extensions.get(id).unwrap().unwrap()
}

/// Whether decoding `der` as an extension value of type `T` is refused as a broken rule.
fn refused<'a, T: bouncycastle_pkix::asn1::Decode<'a>>(der: &'a [u8]) -> bool {
    matches!(
        Extension::new(x509_oid::ID_CE, false, der).value::<T>(),
        Err(PKIXError::ASN1(e))
            if *e.kind() == bouncycastle_pkix::asn1::ErrorKind::ConstraintViolated
    )
}

#[test]
fn an_openssl_certificates_extensions_are_read() {
    let certificate = der(CERTIFICATE, label::CERTIFICATE);
    let certificate = Certificate::from_der(&certificate).unwrap();
    let extensions = certificate.tbs().extensions.as_ref().unwrap();
    let mut name = [0u8; 32];
    let example = example(&mut name);

    let aki = extensions.authority_key_identifier().unwrap().unwrap();
    assert_eq!(aki.key_identifier.unwrap().as_bytes(), AUTHORITY_KEY);
    assert_eq!(
        all(aki.authority_cert_issuer.unwrap().iter()),
        [GeneralName::DirectoryName(certificate.tbs().issuer.clone())]
    );
    assert_eq!(aki.authority_cert_serial_number.unwrap().as_bytes(), AUTHORITY_SERIAL);

    assert_eq!(extensions.subject_key_identifier().unwrap().unwrap().as_bytes(), SUBJECT_KEY);

    let policies = all(extensions.certificate_policies().unwrap().unwrap().iter());
    assert_eq!(policies.len(), 2);
    assert_eq!(policies[0].policy_identifier, POLICY);
    let qualifiers = all(policies[0].qualifiers());
    assert_eq!(qualifiers.len(), 2);
    assert_eq!(qualifiers[0].cps_uri().unwrap().unwrap().as_str(), "http://example.org/cps");
    assert!(qualifiers[0].user_notice().unwrap().is_none());
    assert!(qualifiers[1].cps_uri().unwrap().is_none());
    let notice = qualifiers[1].user_notice().unwrap().unwrap();
    let reference = notice.notice_ref.unwrap();
    // OpenSSL writes the organization as a VisibleString.
    assert!(matches!(reference.organization, DisplayText::VisibleString(_)));
    assert_eq!(reference.organization.as_str(), Some("Example Org"));
    let numbers: Vec<_> = all(reference.notice_numbers.iter());
    assert_eq!(numbers, [Int::new(&[1]).unwrap(), Int::new(&[2]).unwrap()]);
    let text = notice.explicit_text.unwrap();
    assert!(matches!(text, DisplayText::UTF8String(_)));
    assert_eq!(text.as_str(), Some("Relied on at your own risk"));
    assert_eq!(policies[1].policy_identifier, x509_oid::ANY_POLICY);
    assert_eq!(policies[1].qualifiers().count(), 0);

    assert_eq!(
        all(extensions.policy_mappings().unwrap().unwrap().iter()),
        [
            PolicyMapping { issuer_domain_policy: POLICY, subject_domain_policy: oid!("1.2.3.5") },
            PolicyMapping {
                issuer_domain_policy: oid!("1.2.3.6"),
                subject_domain_policy: oid!("1.2.3.7")
            },
        ]
    );

    assert!(written(extensions, &x509_oid::ID_CE_SUBJECT_ALT_NAME).critical);
    let san = all(extensions.subject_alt_name().unwrap().unwrap().iter());
    assert_eq!(san.len(), 8);
    assert_eq!(san[0], email("subject@example.org"));
    assert_eq!(san[1], GeneralName::DNSName(ia5("www.example.org")));
    assert_eq!(san[2], uri("http://www.example.org/"));
    assert_eq!(san[3], GeneralName::IPAddress(OctetString::new(&IPV4)));
    assert_eq!(san[4], GeneralName::IPAddress(OctetString::new(&IPV6)));
    assert_eq!(san[5], GeneralName::RegisteredID(POLICY));
    assert_eq!(san[6], GeneralName::DirectoryName(example.clone()));
    let GeneralName::OtherName(other) = &san[7] else { panic!("an otherName: {:?}", san[7]) };
    assert_eq!(other.type_id, UPN);
    assert_eq!(other.value.contents(), b"user@example.org");

    assert_eq!(
        all(extensions.issuer_alt_name().unwrap().unwrap().iter()),
        [email("ca@example.org"), uri("http://ca.example.org/")]
    );

    let attributes = all(extensions.subject_directory_attributes().unwrap().unwrap().iter());
    assert_eq!(attributes.len(), 1);
    assert_eq!(attributes[0].r#type, COUNTRY_OF_CITIZENSHIP);
    let values = all(attributes[0].values());
    assert_eq!(values.len(), 1);
    assert_eq!(values[0].contents(), b"AU");

    assert!(written(extensions, &x509_oid::ID_CE_NAME_CONSTRAINTS).critical);
    let constraints = extensions.name_constraints().unwrap().unwrap();
    assert_eq!(
        all(constraints.permitted_subtrees.unwrap().iter()),
        [
            GeneralSubtree::new(GeneralName::DNSName(ia5(".example.org"))),
            GeneralSubtree::new(GeneralName::DirectoryName(example)),
        ]
    );
    let excluded = all(constraints.excluded_subtrees.unwrap().iter());
    assert_eq!(excluded.len(), 2);
    assert_eq!(excluded[0].base, GeneralName::IPAddress(OctetString::new(&IPV4_SUBNET)));
    assert_eq!((excluded[0].minimum, excluded[0].maximum), (0, None));
    assert_eq!(excluded[1].base, email(".bad.example"));

    assert_eq!(
        extensions.policy_constraints().unwrap().unwrap(),
        PolicyConstraints { require_explicit_policy: Some(2), inhibit_policy_mapping: Some(0) }
    );
    assert_eq!(extensions.inhibit_any_policy().unwrap(), Some(3));

    let freshest = all(extensions.freshest_crl().unwrap().unwrap().iter());
    assert_eq!(freshest.len(), 1);
    assert_eq!(all(freshest[0].full_names()), [uri("http://crl.example.org/delta.crl")]);

    assert_eq!(
        all(extensions.authority_info_access().unwrap().unwrap().iter()),
        [
            AccessDescription {
                access_method: x509_oid::ID_AD_OCSP,
                access_location: uri("http://ocsp.example.org/")
            },
            AccessDescription {
                access_method: x509_oid::ID_AD_CA_ISSUERS,
                access_location: uri("http://ca.example.org/ca.cer")
            },
        ]
    );
    assert_eq!(
        all(extensions.subject_info_access().unwrap().unwrap().iter()),
        [
            AccessDescription {
                access_method: x509_oid::ID_AD_CA_REPOSITORY,
                access_location: uri("http://repo.example.org/")
            },
            AccessDescription {
                access_method: x509_oid::ID_AD_TIME_STAMPING,
                access_location: uri("http://tsa.example.org/")
            },
        ]
    );

    // The CRL's extensions are not a certificate's, nor the ones it has no instance of.
    assert!(extensions.crl_number().unwrap().is_none());
    assert!(extensions.delta_crl_indicator().unwrap().is_none());
    assert!(extensions.basic_constraints().unwrap().is_none());
}

#[test]
fn an_openssl_crls_extensions_are_read() {
    let crl = der(CRL, label::X509_CRL);
    let crl = CertificateList::from_der(&crl).unwrap();
    let extensions = crl.tbs().crl_extensions.as_ref().unwrap();

    let aki = extensions.authority_key_identifier().unwrap().unwrap();
    assert_eq!(aki.key_identifier.unwrap().as_bytes(), AUTHORITY_KEY);
    assert!(aki.authority_cert_issuer.is_none() && aki.authority_cert_serial_number.is_none());
    assert_eq!(
        all(extensions.issuer_alt_name().unwrap().unwrap().iter()),
        [email("ca@example.org")]
    );
    assert_eq!(extensions.crl_number().unwrap().unwrap().0.as_bytes(), CRL_NUMBER);
    assert!(!written(extensions, &x509_oid::ID_CE_CRL_NUMBER).critical);
    assert_eq!(extensions.delta_crl_indicator().unwrap().unwrap().0.as_bytes(), [7]);
    assert!(written(extensions, &x509_oid::ID_CE_DELTA_CRL_INDICATOR).critical);
    let freshest = all(extensions.freshest_crl().unwrap().unwrap().iter());
    assert_eq!(all(freshest[0].full_names()), [uri("http://crl.example.org/delta.crl")]);
    let access = all(extensions.authority_info_access().unwrap().unwrap().iter());
    assert_eq!(access.len(), 1);
    assert_eq!(access[0].access_method, x509_oid::ID_AD_CA_ISSUERS);
    assert!(extensions.subject_alt_name().unwrap().is_none());
}

/// The same values built here are the extensions OpenSSL wrote: identifier, criticality
/// and octets.
#[test]
fn built_certificate_extensions_encode_as_openssl_encoded_them() {
    let certificate = der(CERTIFICATE, label::CERTIFICATE);
    let certificate = Certificate::from_der(&certificate).unwrap();
    let extensions = certificate.tbs().extensions.as_ref().unwrap();
    let mut name = [0u8; 32];
    let example = example(&mut name);
    let mut scratch = [0u8; 256];

    let issuer = [GeneralName::DirectoryName(certificate.tbs().issuer.clone())];
    let aki = AuthorityKeyIdentifier {
        key_identifier: Some(OctetString::new(&AUTHORITY_KEY)),
        authority_cert_issuer: Some(GeneralNames::from_slice(&issuer)),
        authority_cert_serial_number: Some(Int::new(&AUTHORITY_SERIAL).unwrap()),
    };
    assert_eq!(
        aki.to_extension(false, &mut scratch).unwrap(),
        written(extensions, &x509_oid::ID_CE_AUTHORITY_KEY_IDENTIFIER)
    );

    let id = x509_oid::ID_CE_SUBJECT_KEY_IDENTIFIER;
    assert_eq!(
        Extension::from_value(id.clone(), false, &OctetString::new(&SUBJECT_KEY), &mut scratch)
            .unwrap(),
        written(extensions, &id)
    );

    let numbers = [Int::new(&[1]).unwrap(), Int::new(&[2]).unwrap()];
    let notice = UserNotice {
        notice_ref: Some(NoticeReference {
            organization: DisplayText::VisibleString(VisibleString::new("Example Org").unwrap()),
            notice_numbers: bouncycastle_pkix::asn1::SequenceOf::from_slice(&numbers),
        }),
        explicit_text: Some(DisplayText::UTF8String(UTF8String::new("Relied on at your own risk"))),
    };
    let (mut cps_scratch, mut notice_scratch) = ([0u8; 32], [0u8; 64]);
    let qualifiers = [
        PolicyQualifierInfo::from_cps_uri(&ia5("http://example.org/cps"), &mut cps_scratch)
            .unwrap(),
        PolicyQualifierInfo::from_user_notice(&notice, &mut notice_scratch).unwrap(),
    ];
    // The same qualifiers from `Vec`s that start empty.
    let (mut cps_grown, mut notice_grown) = (Vec::new(), Vec::new());
    let cps = ia5("http://example.org/cps");
    let grown = [
        PolicyQualifierInfo::from_cps_uri_vec_backed(&cps, &mut cps_grown).unwrap(),
        PolicyQualifierInfo::from_user_notice_vec_backed(&notice, &mut notice_grown).unwrap(),
    ];
    for (grown, fixed) in grown.iter().zip(&qualifiers) {
        assert_eq!(grown.policy_qualifier_id, fixed.policy_qualifier_id);
        assert_eq!(grown.qualifier.raw(), fixed.qualifier.raw());
    }
    let policies = [
        PolicyInformation::new(POLICY).with_qualifiers(&qualifiers),
        PolicyInformation::new(x509_oid::ANY_POLICY),
    ];
    assert_eq!(
        CertificatePolicies::from_slice(&policies).to_extension(false, &mut scratch).unwrap(),
        written(extensions, &x509_oid::ID_CE_CERTIFICATE_POLICIES)
    );

    let mappings = [
        PolicyMapping { issuer_domain_policy: POLICY, subject_domain_policy: oid!("1.2.3.5") },
        PolicyMapping {
            issuer_domain_policy: oid!("1.2.3.6"),
            subject_domain_policy: oid!("1.2.3.7"),
        },
    ];
    assert_eq!(
        PolicyMappings::from_slice(&mappings).to_extension(false, &mut scratch).unwrap(),
        written(extensions, &x509_oid::ID_CE_POLICY_MAPPINGS)
    );

    let mut upn = [0u8; 32];
    let upn = encode_to_slice(&UTF8String::new("user@example.org"), &mut upn).unwrap();
    let names = [
        email("subject@example.org"),
        GeneralName::DNSName(ia5("www.example.org")),
        uri("http://www.example.org/"),
        GeneralName::IPAddress(OctetString::new(&IPV4)),
        GeneralName::IPAddress(OctetString::new(&IPV6)),
        GeneralName::RegisteredID(POLICY),
        GeneralName::DirectoryName(example.clone()),
        GeneralName::OtherName(AnotherName { type_id: UPN, value: Any::from_der(upn).unwrap() }),
    ];
    let id = x509_oid::ID_CE_SUBJECT_ALT_NAME;
    assert_eq!(
        Extension::from_value(id.clone(), true, &GeneralNames::from_slice(&names), &mut scratch)
            .unwrap(),
        written(extensions, &id)
    );

    let names = [email("ca@example.org"), uri("http://ca.example.org/")];
    let id = x509_oid::ID_CE_ISSUER_ALT_NAME;
    assert_eq!(
        Extension::from_value(id.clone(), false, &GeneralNames::from_slice(&names), &mut scratch)
            .unwrap(),
        written(extensions, &id)
    );

    let mut country = [0u8; 8];
    let country = encode_to_slice(&PrintableString::new("AU").unwrap(), &mut country).unwrap();
    let values = [Any::from_der(country).unwrap()];
    let attributes =
        [Attribute { r#type: COUNTRY_OF_CITIZENSHIP, values: SetOf::from_slice(&values) }];
    let id = x509_oid::ID_CE_SUBJECT_DIRECTORY_ATTRIBUTES;
    let value = SubjectDirectoryAttributes::from_slice(&attributes);
    assert_eq!(
        Extension::from_value(id.clone(), false, &value, &mut scratch).unwrap(),
        written(extensions, &id)
    );

    let permitted = [
        GeneralSubtree::new(GeneralName::DNSName(ia5(".example.org"))),
        GeneralSubtree::new(GeneralName::DirectoryName(example)),
    ];
    let excluded = [
        GeneralSubtree::new(GeneralName::IPAddress(OctetString::new(&IPV4_SUBNET))),
        GeneralSubtree::new(email(".bad.example")),
    ];
    let constraints = NameConstraints {
        permitted_subtrees: Some(GeneralSubtrees::from_slice(&permitted)),
        excluded_subtrees: Some(GeneralSubtrees::from_slice(&excluded)),
    };
    assert_eq!(
        constraints.to_extension(true, &mut scratch).unwrap(),
        written(extensions, &x509_oid::ID_CE_NAME_CONSTRAINTS)
    );

    let constraints =
        PolicyConstraints { require_explicit_policy: Some(2), inhibit_policy_mapping: Some(0) };
    assert_eq!(
        constraints.to_extension(true, &mut scratch).unwrap(),
        written(extensions, &x509_oid::ID_CE_POLICY_CONSTRAINTS)
    );

    let id = x509_oid::ID_CE_INHIBIT_ANY_POLICY;
    assert_eq!(
        Extension::from_value(id.clone(), true, &3u32, &mut scratch).unwrap(),
        written(extensions, &id)
    );

    let names = [uri("http://crl.example.org/delta.crl")];
    let points = [DistributionPoint::from_full_name(GeneralNames::from_slice(&names))];
    let id = x509_oid::ID_CE_FRESHEST_CRL;
    let value = CRLDistributionPoints::from_slice(&points);
    assert_eq!(
        Extension::from_value(id.clone(), false, &value, &mut scratch).unwrap(),
        written(extensions, &id)
    );

    let access = [
        AccessDescription {
            access_method: x509_oid::ID_AD_OCSP,
            access_location: uri("http://ocsp.example.org/"),
        },
        AccessDescription {
            access_method: x509_oid::ID_AD_CA_ISSUERS,
            access_location: uri("http://ca.example.org/ca.cer"),
        },
    ];
    assert_eq!(
        AuthorityInfoAccess::from_slice(&access).to_extension(false, &mut scratch).unwrap(),
        written(extensions, &x509_oid::ID_PE_AUTHORITY_INFO_ACCESS)
    );
    let access = [
        AccessDescription {
            access_method: x509_oid::ID_AD_CA_REPOSITORY,
            access_location: uri("http://repo.example.org/"),
        },
        AccessDescription {
            access_method: x509_oid::ID_AD_TIME_STAMPING,
            access_location: uri("http://tsa.example.org/"),
        },
    ];
    assert_eq!(
        SubjectInfoAccess::from_slice(&access).to_extension(false, &mut scratch).unwrap(),
        written(extensions, &x509_oid::ID_PE_SUBJECT_INFO_ACCESS)
    );
}

#[test]
fn built_crl_extensions_encode_as_openssl_encoded_them() {
    let crl = der(CRL, label::X509_CRL);
    let crl = CertificateList::from_der(&crl).unwrap();
    let extensions = crl.tbs().crl_extensions.as_ref().unwrap();
    let mut scratch = [0u8; 64];

    assert_eq!(
        AuthorityKeyIdentifier::from_key_identifier(&AUTHORITY_KEY)
            .to_extension(false, &mut scratch)
            .unwrap(),
        written(extensions, &x509_oid::ID_CE_AUTHORITY_KEY_IDENTIFIER)
    );
    assert_eq!(
        CRLNumber(Int::new(&CRL_NUMBER).unwrap()).to_extension(false, &mut scratch).unwrap(),
        written(extensions, &x509_oid::ID_CE_CRL_NUMBER)
    );
    let id = x509_oid::ID_CE_DELTA_CRL_INDICATOR;
    let base = CRLNumber(Int::new(&[7]).unwrap());
    assert_eq!(
        Extension::from_value(id.clone(), true, &base, &mut scratch).unwrap(),
        written(extensions, &id)
    );
}

/// `ediPartyName`, which OpenSSL's configuration does not write, survives its encoding, and
/// an `x400Address` is kept with its tag.
#[test]
fn the_remaining_general_names_round_trip() {
    let party = GeneralName::EDIPartyName(EDIPartyName {
        name_assigner: Some(DirectoryString::PrintableString(
            PrintableString::new("Assigner").unwrap(),
        )),
        party_name: DirectoryString::UTF8String(UTF8String::new("Party")),
    });
    let mut scratch = [0u8; 64];
    let der = encode_to_slice(&party, &mut scratch).unwrap();
    // [5] { [0] { PrintableString }, [1] { UTF8String } }
    assert_eq!(der[..2], [0xA5, 0x15]);
    assert_eq!(der[2..4], [0xA0, 0x0A]);
    assert_eq!(der[14..16], [0xA1, 0x07]);
    let der = der.to_vec();
    assert_eq!(
        Extension::new(x509_oid::ID_CE, false, &der).value::<GeneralName<'_>>().unwrap(),
        party
    );

    let x400 = [0xA3, 0x02, 0x30, 0x00];
    let name = Extension::new(x509_oid::ID_CE, false, &x400).value::<GeneralName<'_>>().unwrap();
    let GeneralName::Unknown(any) = name else { panic!("kept as encoded: {name:?}") };
    assert_eq!(any.raw(), x400);
}

#[test]
fn what_the_profile_forbids_is_refused() {
    let mut scratch = [0u8; 64];

    // An authority's issuer without its serial number, and the reverse.
    let names = [email("ca@example.org")];
    let mut aki = AuthorityKeyIdentifier::from_key_identifier(&AUTHORITY_KEY);
    aki.authority_cert_issuer = Some(GeneralNames::from_slice(&names));
    assert!(aki.to_extension(false, &mut scratch).is_err());
    aki.authority_cert_serial_number = Some(Int::new(&[1]).unwrap());
    assert!(aki.to_extension(false, &mut scratch).is_ok());
    aki.authority_cert_issuer = None;
    assert!(aki.to_extension(false, &mut scratch).is_err());
    // { [2] 1 }
    assert!(refused::<AuthorityKeyIdentifier<'_>>(&[0x30, 0x03, 0x82, 0x01, 0x01]));
    // The empty value is every field absent, and decodes.
    assert!(!refused::<AuthorityKeyIdentifier<'_>>(&[0x30, 0x00]));

    // Empty constraints.
    assert!(refused::<NameConstraints<'_>>(&[0x30, 0x00]));
    assert!(refused::<PolicyConstraints>(&[0x30, 0x00]));
    let empty = NameConstraints { permitted_subtrees: None, excluded_subtrees: None };
    assert!(empty.to_extension(true, &mut scratch).is_err());
    let empty = PolicyConstraints { require_explicit_policy: None, inhibit_policy_mapping: None };
    assert!(empty.to_extension(true, &mut scratch).is_err());
    // One field of either is enough.
    let one = PolicyConstraints { require_explicit_policy: None, inhibit_policy_mapping: Some(1) };
    assert_eq!(
        one.to_extension(true, &mut scratch).unwrap().extn_value.as_bytes(),
        [0x30, 0x03, 0x81, 0x01, 0x01]
    );
    let one = PolicyConstraints { require_explicit_policy: Some(1), inhibit_policy_mapping: None };
    assert!(one.to_extension(true, &mut scratch).is_ok());
    let subtrees = [GeneralSubtree::new(email("example.org"))];
    let one = NameConstraints {
        permitted_subtrees: None,
        excluded_subtrees: Some(GeneralSubtrees::from_slice(&subtrees)),
    };
    assert!(one.to_extension(true, &mut scratch).is_ok());
    let one = NameConstraints {
        permitted_subtrees: Some(GeneralSubtrees::from_slice(&subtrees)),
        excluded_subtrees: None,
    };
    assert!(one.to_extension(true, &mut scratch).is_ok());

    // A policy named twice; two policies are not.
    let twice = [PolicyInformation::new(POLICY), PolicyInformation::new(POLICY)];
    assert!(CertificatePolicies::from_slice(&twice).to_extension(false, &mut scratch).is_err());
    let two = [PolicyInformation::new(POLICY), PolicyInformation::new(x509_oid::ANY_POLICY)];
    assert!(CertificatePolicies::from_slice(&two).to_extension(false, &mut scratch).is_ok());
    // { { 1.2.3.4 } { 1.2.3.4 } }
    assert!(refused::<CertificatePolicies<'_>>(&[
        0x30, 0x0E, 0x30, 0x05, 0x06, 0x03, 0x2A, 0x03, 0x04, 0x30, 0x05, 0x06, 0x03, 0x2A, 0x03,
        0x04,
    ]));

    // Sequences that must have an element.
    assert!(refused::<GeneralNames<'_>>(&[0x30, 0x00]));
    assert!(refused::<CertificatePolicies<'_>>(&[0x30, 0x00]));
    assert!(refused::<PolicyMappings<'_>>(&[0x30, 0x00]));
    assert!(refused::<AuthorityInfoAccess<'_>>(&[0x30, 0x00]));
    assert!(refused::<SubjectInfoAccess<'_>>(&[0x30, 0x00]));
    assert!(refused::<SubjectDirectoryAttributes<'_>>(&[0x30, 0x00]));
    // { permittedSubtrees [0] {} }
    assert!(refused::<NameConstraints<'_>>(&[0x30, 0x02, 0xA0, 0x00]));

    // A negative CRL number.
    assert!(refused::<CRLNumber<'_>>(&[0x02, 0x01, 0xFF]));
    assert!(!refused::<CRLNumber<'_>>(&[0x02, 0x01, 0x00]));
    let negative = CRLNumber(Int::new(&[0xFF]).unwrap());
    assert!(negative.to_extension(false, &mut scratch).is_err());
}

/// A subtree with a minimum and a maximum, which this profile does not write, is read.
#[test]
fn a_subtrees_distances_are_read() {
    // { base dNSName "a", minimum [0] 1, maximum [1] 2 }
    let der = [0x30, 0x09, 0x82, 0x01, b'a', 0x80, 0x01, 0x01, 0x81, 0x01, 0x02];
    let subtree =
        Extension::new(x509_oid::ID_CE, false, &der).value::<GeneralSubtree<'_>>().unwrap();
    assert_eq!((subtree.minimum, subtree.maximum), (1, Some(2)));
    let mut scratch = [0u8; 16];
    assert_eq!(encode_to_slice(&subtree, &mut scratch).unwrap(), der);
    // An encoded default is not DER.
    let der = [0x30, 0x06, 0x82, 0x01, b'a', 0x80, 0x01, 0x00];
    assert!(Extension::new(x509_oid::ID_CE, false, &der).value::<GeneralSubtree<'_>>().is_err());
}
