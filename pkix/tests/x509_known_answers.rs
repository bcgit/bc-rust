//! Fields of four PKITS certificates, against `openssl x509 -inform DER -noout -text -serial`
//! run on the same files: the trust anchor (a self-signed CA), a CA with `pathlen:0`, an end
//! entity, and the end entity whose `notBefore` is a GeneralizedTime.

#[path = "x509_common/mod.rs"]
mod common;

use bouncycastle_pkix::asn1::Oid;
use bouncycastle_pkix::x509::{
    AlgorithmParameters, Certificate, KeyUsage, Name, RelativeDistinguishedName, Time, Version, oid,
};

/// The attributes of a name as `(type, text)`, one RDN of one attribute each in PKITS.
fn attributes(name: &Name<'_>) -> Vec<(Oid<'static>, String)> {
    name.iter()
        .map(|rdn: Result<RelativeDistinguishedName<'_>, _>| {
            let rdn = rdn.unwrap();
            assert_eq!(rdn.len(), 1);
            let attribute = rdn.iter().next().unwrap().unwrap();
            let text = attribute.value.as_str().expect("a string attribute").to_owned();
            assert!(attribute.value.is_directory_string());
            let oid =
                [oid::ID_AT_COUNTRY_NAME, oid::ID_AT_ORGANIZATION_NAME, oid::ID_AT_COMMON_NAME]
                    .into_iter()
                    .find(|known| *known == attribute.r#type)
                    .expect("a known attribute type");
            (oid, text)
        })
        .collect()
}

fn dn(c: &str, o: &str, cn: &str) -> Vec<(Oid<'static>, String)> {
    vec![
        (oid::ID_AT_COUNTRY_NAME, c.to_owned()),
        (oid::ID_AT_ORGANIZATION_NAME, o.to_owned()),
        (oid::ID_AT_COMMON_NAME, cn.to_owned()),
    ]
}

/// Serial, extension count, key usage mask, basic constraints, and the identifiers of every
/// extension in order (authority key identifier is `{ id-ce 35 }`, subject key identifier
/// `{ id-ce 14 }`, certificate policies `{ id-ce 32 }`, RFC 5280 Sections 4.2.1.1, 4.2.1.2
/// and 4.2.1.4).
type Summary = (Vec<u8>, usize, Option<u16>, Option<(bool, Option<u32>)>);

fn summary(cert: &Certificate<'_>) -> Summary {
    let extensions = cert.tbs().extensions.as_ref().unwrap();
    let ku = extensions.key_usage().unwrap().map(|ku| ku.bits());
    let bc =
        extensions.basic_constraints().unwrap().map(|bc| (bc.is_ca(), bc.path_len_constraint()));
    (cert.tbs().serial_number.as_bytes().to_vec(), extensions.len(), ku, bc)
}

#[test]
fn trust_anchor_root_certificate() {
    let Some(der) = common::pkits_cert("TrustAnchorRootCertificate.crt") else { return };
    let cert = Certificate::from_der(&der).unwrap();
    let tbs = cert.tbs();
    assert_eq!(tbs.version, Version::V3);
    assert_eq!(attributes(&tbs.issuer), dn("US", "Test Certificates", "Trust Anchor"));
    assert_eq!(tbs.subject, tbs.issuer);
    assert_eq!(tbs.validity.not_before.fields(), (2001, 4, 19, 14, 57, 20));
    assert_eq!(tbs.validity.not_after.fields(), (2011, 4, 19, 14, 57, 20));
    assert!(matches!(tbs.validity.not_before, Time::UtcTime(_)));
    // sha1WithRSAEncryption carries NULL parameters; so does the RSA key's identifier.
    assert_eq!(
        cert.signature_algorithm.parameters,
        Some(AlgorithmParameters::Null(Default::default()))
    );
    assert_eq!(
        tbs.subject_public_key_info.algorithm.parameters,
        Some(AlgorithmParameters::Null(Default::default()))
    );
    assert_eq!(tbs.subject_public_key_info.subject_public_key.unused_bits(), 0);
    assert_eq!(
        summary(&cert),
        (vec![1], 3, Some(KeyUsage::keyCertSign | KeyUsage::cRLSign), Some((true, None)))
    );
    let extensions = tbs.extensions.as_ref().unwrap();
    let ids: Vec<String> = extensions.iter().map(|e| e.unwrap().extn_id.to_string()).collect();
    assert_eq!(ids, ["2.5.29.14", "2.5.29.15", "2.5.29.19"]);
    let critical: Vec<bool> = extensions.iter().map(|e| e.unwrap().critical).collect();
    assert_eq!(critical, [false, true, true]);
}

#[test]
fn path_len_constraint_0_ca_certificate() {
    let Some(der) = common::pkits_cert("pathLenConstraint0CACert.crt") else { return };
    let cert = Certificate::from_der(&der).unwrap();
    let tbs = cert.tbs();
    assert_eq!(attributes(&tbs.issuer), dn("US", "Test Certificates", "Trust Anchor"));
    assert_eq!(attributes(&tbs.subject), dn("US", "Test Certificates", "pathLenConstraint0 CA"));
    assert_eq!(
        summary(&cert),
        (vec![26], 5, Some(KeyUsage::keyCertSign | KeyUsage::cRLSign), Some((true, Some(0))))
    );
    let ids: Vec<String> =
        tbs.extensions.as_ref().unwrap().iter().map(|e| e.unwrap().extn_id.to_string()).collect();
    assert_eq!(ids, ["2.5.29.35", "2.5.29.14", "2.5.29.15", "2.5.29.32", "2.5.29.19"]);
}

#[test]
fn valid_certificate_path_test1_end_entity() {
    let Some(der) = common::pkits_cert("ValidCertificatePathTest1EE.crt") else { return };
    let cert = Certificate::from_der(&der).unwrap();
    let tbs = cert.tbs();
    assert_eq!(attributes(&tbs.issuer), dn("US", "Test Certificates", "Good CA"));
    assert_eq!(
        attributes(&tbs.subject),
        dn("US", "Test Certificates", "Valid EE Certificate Test1")
    );
    let usage = KeyUsage::digitalSignature
        | KeyUsage::nonRepudiation
        | KeyUsage::keyEncipherment
        | KeyUsage::dataEncipherment;
    assert_eq!(summary(&cert), (vec![1], 4, Some(usage), None));
    let ku = tbs.extensions.as_ref().unwrap().key_usage().unwrap().unwrap();
    assert!(!ku.has(KeyUsage::keyCertSign) && !ku.has(KeyUsage::decipherOnly));
}

#[test]
fn generalized_time_not_before() {
    let Some(der) = common::pkits_cert("ValidGeneralizedTimenotBeforeDateTest4EE.crt") else {
        return;
    };
    let cert = Certificate::from_der(&der).unwrap();
    let validity = &cert.tbs().validity;
    assert!(matches!(validity.not_before, Time::GeneralTime(_)));
    assert_eq!(validity.not_before.fields(), (2002, 1, 1, 12, 1, 0));
    assert!(matches!(validity.not_after, Time::UtcTime(_)));
    assert_eq!(validity.not_after.fields(), (2011, 4, 19, 14, 57, 20));
    assert_eq!(cert.tbs().serial_number.as_bytes(), [5]);
}
