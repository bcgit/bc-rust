//! `ExtensionsBuilder` against `Extensions::from_slice` over the per-type `to_extension`s.

use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{
    Config, Encode, ErrorKind, GeneralizedTime, IA5String, Int, OID, OctetString, SequenceOf,
    decode_from_slice, encode_to_slice,
};
use bouncycastle_pkix::x509::{
    AccessDescription, AuthorityInfoAccess, AuthorityKeyIdentifier, BasicConstraints,
    CRLDistributionPoints, CRLNumber, CRLReason, CertificatePolicies, DistributionPoint,
    DistributionPointName, ExtendedKeyUsage, Extension, Extensions, ExtensionsBuilder, GeneralName,
    GeneralNames, GeneralSubtree, GeneralSubtrees, InvalidityDate, IssuingDistributionPoint,
    KeyUsage, NameConstraints, PolicyConstraints, PolicyInformation, PolicyMapping, PolicyMappings,
    SubjectInfoAccess, oid,
};

const CA: BasicConstraints = BasicConstraints::ca_with_path_len(1);
const KEY_ID: [u8; 20] = [0x5A; 20];

fn encoded(extensions: &Extensions<'_>) -> Vec<u8> {
    let mut out = [0u8; 512];
    encode_to_slice(extensions, &mut out).unwrap().to_vec()
}

/// Every named step writes what the value's own `to_extension` writes, in the order given.
#[test]
fn steps_match_to_extension() {
    let purposes = [oid::ID_KP_SERVER_AUTH, oid::ID_KP_CLIENT_AUTH];
    let akid = AuthorityKeyIdentifier::from_key_identifier(&KEY_ID);
    let names = [GeneralName::DNSName(IA5String::new("example.org").unwrap())];
    let names = GeneralNames(SequenceOf::from_slice(&names));

    let (mut a, mut b, mut c, mut d, mut e, mut f) =
        ([0u8; 64], [0u8; 64], [0u8; 64], [0u8; 64], [0u8; 64], [0u8; 64]);
    let mut bits = [0u8; 2];
    let ski = OctetString::new(&KEY_ID);
    let list = [
        CA.to_extension(true, &mut a).unwrap(),
        KeyUsage::from_bits(KeyUsage::keyCertSign | KeyUsage::decipherOnly, &mut bits)
            .unwrap()
            .to_extension(true, &mut b)
            .unwrap(),
        ExtendedKeyUsage::from_slice(&purposes).to_extension(false, &mut c).unwrap(),
        Extension::from_value(oid::ID_CE_SUBJECT_KEY_IDENTIFIER, false, &ski, &mut d).unwrap(),
        akid.to_extension(false, &mut e).unwrap(),
        Extension::from_value(oid::ID_CE_SUBJECT_ALT_NAME, true, &names, &mut f).unwrap(),
    ];
    let mut expected_scratch = [0u8; 512];
    let expected = Extensions::from_slice(&list, &mut expected_scratch).unwrap();

    let mut scratch = [0u8; 512];
    let built = ExtensionsBuilder::new(&mut scratch)
        .with_basic_constraints(true, CA)
        .with_key_usage(true, KeyUsage::keyCertSign | KeyUsage::decipherOnly)
        .with_extended_key_usage(false, &purposes)
        .with_subject_key_identifier(&KEY_ID)
        .with_authority_key_identifier(&akid)
        .with_subject_alt_name(true, &names)
        .finish()
        .unwrap();
    assert_eq!(encoded(&built), encoded(&expected));
    assert_eq!(built.len(), 6);
}

/// `with_extension` copies an encoded extension, and `with_value` encodes any value.
#[test]
fn raw_and_typed_values() {
    let mut a = [0u8; 16];
    let bc = CA.to_extension(false, &mut a).unwrap();
    let mut scratch = [0u8; 128];
    let built = ExtensionsBuilder::new(&mut scratch)
        .with_extension(&bc)
        .with_value(oid::ID_CE_INHIBIT_ANY_POLICY, true, &3u32)
        .finish()
        .unwrap();
    let first = built.get(&oid::ID_CE_BASIC_CONSTRAINTS).unwrap().unwrap();
    assert_eq!(first, bc);
    assert!(built.get(&oid::ID_CE_INHIBIT_ANY_POLICY).unwrap().unwrap().critical);
    assert_eq!(built.inhibit_any_policy().unwrap(), Some(3));
}

fn kind(result: Result<Extensions<'_>, PKIXError>) -> ErrorKind {
    match result {
        Err(PKIXError::ASN1(e)) => e.kind().clone(),
        other => panic!("{other:?}"),
    }
}

/// No extension, a repeated identifier and an empty purpose list are refused.
#[test]
fn refusals() {
    let mut scratch = [0u8; 128];
    assert_eq!(kind(ExtensionsBuilder::new(&mut scratch).finish()), ErrorKind::ConstraintViolated);
    let twice = ExtensionsBuilder::new(&mut scratch)
        .with_key_usage(true, KeyUsage::cRLSign)
        .with_key_usage(true, KeyUsage::cRLSign)
        .finish();
    assert_eq!(kind(twice), ErrorKind::ConstraintViolated);
    let none = ExtensionsBuilder::new(&mut scratch).with_extended_key_usage(false, &[]).finish();
    assert_eq!(kind(none), ErrorKind::ConstraintViolated);
}

/// The scratch is exactly the encoding's length: one octet fewer fails at whichever step
/// runs out, or at `finish` for the outer header, and the first error is the one reported.
#[test]
fn scratch_bounds() {
    let build = |scratch: &mut [u8]| {
        ExtensionsBuilder::new(scratch)
            .with_basic_constraints(true, CA)
            .with_subject_key_identifier(&KEY_ID)
            .finish()
            .map(|e| encoded(&e).len())
    };
    let len = build(&mut [0u8; 128]).unwrap();
    assert_eq!(build(&mut vec![0u8; len]).unwrap(), len);
    for short in 0..len {
        let result = build(&mut vec![0u8; short]);
        assert!(
            matches!(&result, Err(PKIXError::ASN1(e)) if matches!(e.kind(), ErrorKind::InsufficientSize { .. })),
            "{short}: {result:?}"
        );
    }
    // A step after a failed one does nothing, and the first failure is what is reported.
    let mut scratch = [0u8; 128];
    let result = ExtensionsBuilder::new(&mut scratch)
        .with_extended_key_usage(false, &[])
        .with_basic_constraints(true, CA)
        .finish();
    assert_eq!(kind(result), ErrorKind::ConstraintViolated);
}

fn der(value: &impl Encode) -> Vec<u8> {
    let mut out = [0u8; 256];
    encode_to_slice(value, &mut out).unwrap().to_vec()
}

/// `step` writes the one extension `id` with `critical` and `value`, octet for octet what
/// `with_value` writes, `read` gives the DER of what the typed reader reads back, and the
/// step taken twice is a repeated extension.
fn step_writes<T: Encode>(
    step: impl for<'s> Fn(ExtensionsBuilder<'s>) -> ExtensionsBuilder<'s>,
    id: OID<'static>,
    critical: bool,
    value: &T,
    read: impl Fn(&Extensions<'_>) -> Vec<u8>,
) {
    let (mut a, mut b, mut c) = ([0u8; 256], [0u8; 256], [0u8; 512]);
    let built = step(ExtensionsBuilder::new(&mut a)).finish().unwrap();
    assert_eq!(built.len(), 1, "{id}");
    let extension = built.iter().next().unwrap().unwrap();
    assert_eq!(extension.extn_id, id);
    assert_eq!(extension.critical, critical, "{id}");
    assert_eq!(extension.extn_value.as_bytes(), der(value), "{id}");
    assert_eq!(read(&built), der(value), "{id}");
    let by_value = ExtensionsBuilder::new(&mut b).with_value(id.clone(), critical, value).finish();
    assert_eq!(encoded(&built), encoded(&by_value.unwrap()), "{id}");
    let twice = step(step(ExtensionsBuilder::new(&mut c))).finish();
    assert_eq!(kind(twice), ErrorKind::ConstraintViolated, "{id}");
}

/// The steps whose flag RFC 5280 leaves to the CA take it, and write what they are given.
#[test]
fn steps_that_take_the_critical_flag() {
    let policies = [PolicyInformation::new(oid::ANY_POLICY)];
    let policies = CertificatePolicies::from_slice(&policies);
    let mappings = [PolicyMapping {
        issuer_domain_policy: oid::ID_KP_SERVER_AUTH,
        subject_domain_policy: oid::ID_KP_CLIENT_AUTH,
    }];
    let mappings = PolicyMappings::from_slice(&mappings);
    let names = [GeneralName::DNSName(IA5String::new("ca.example.org").unwrap())];
    let names = GeneralNames(SequenceOf::from_slice(&names));
    let points = [DistributionPoint::from_full_name(names.clone())];
    let points = CRLDistributionPoints::from_slice(&points);
    for critical in [false, true] {
        step_writes(
            |b| b.with_certificate_policies(critical, &policies),
            oid::ID_CE_CERTIFICATE_POLICIES,
            critical,
            &policies,
            |e| der(&e.certificate_policies().unwrap().unwrap()),
        );
        step_writes(
            |b| b.with_policy_mappings(critical, &mappings),
            oid::ID_CE_POLICY_MAPPINGS,
            critical,
            &mappings,
            |e| der(&e.policy_mappings().unwrap().unwrap()),
        );
        step_writes(
            |b| b.with_issuer_alt_name(critical, &names),
            oid::ID_CE_ISSUER_ALT_NAME,
            critical,
            &names,
            |e| der(&e.issuer_alt_name().unwrap().unwrap()),
        );
        step_writes(
            |b| b.with_crl_distribution_points(critical, &points),
            oid::ID_CE_CRL_DISTRIBUTION_POINTS,
            critical,
            &points,
            |e| der(&e.crl_distribution_points().unwrap().unwrap()),
        );
    }
}

/// The steps whose flag RFC 5280 fixes write it: critical for the certificate extensions
/// of Sections 4.2.1.10, 4.2.1.11 and 4.2.1.14, not for those of 4.2.1.15, 4.2.2.1 and
/// 4.2.2.2.
#[test]
fn certificate_steps_with_a_fixed_flag() {
    let subtrees = [GeneralSubtree::new(GeneralName::DNSName(IA5String::new(".org").unwrap()))];
    let constraints = NameConstraints {
        permitted_subtrees: Some(GeneralSubtrees::from_slice(&subtrees)),
        excluded_subtrees: None,
    };
    step_writes(
        |b| b.with_name_constraints(&constraints),
        oid::ID_CE_NAME_CONSTRAINTS,
        true,
        &constraints,
        |e| der(&e.name_constraints().unwrap().unwrap()),
    );
    let policy =
        PolicyConstraints { require_explicit_policy: Some(2), inhibit_policy_mapping: None };
    step_writes(
        |b| b.with_policy_constraints(policy),
        oid::ID_CE_POLICY_CONSTRAINTS,
        true,
        &policy,
        |e| der(&e.policy_constraints().unwrap().unwrap()),
    );
    assert_eq!(
        ExtensionsBuilder::new(&mut [0u8; 64])
            .with_policy_constraints(policy)
            .finish()
            .unwrap()
            .policy_constraints()
            .unwrap(),
        Some(policy)
    );
    step_writes(
        |b| b.with_inhibit_any_policy(5),
        oid::ID_CE_INHIBIT_ANY_POLICY,
        true,
        &5u32,
        |e| der(&e.inhibit_any_policy().unwrap().unwrap()),
    );

    let names = [GeneralName::DNSName(IA5String::new("crl.example.org").unwrap())];
    let names = GeneralNames(SequenceOf::from_slice(&names));
    let points = [DistributionPoint::from_full_name(names)];
    let points = CRLDistributionPoints::from_slice(&points);
    step_writes(
        |b| b.with_freshest_crl(&points),
        oid::ID_CE_FRESHEST_CRL,
        false,
        &points,
        |e| der(&e.freshest_crl().unwrap().unwrap()),
    );
    let location = GeneralName::DNSName(IA5String::new("ocsp.example.org").unwrap());
    let descriptions =
        [AccessDescription { access_method: oid::ID_AD_OCSP, access_location: location.clone() }];
    let authority = AuthorityInfoAccess::from_slice(&descriptions);
    step_writes(
        |b| b.with_authority_info_access(&authority),
        oid::ID_PE_AUTHORITY_INFO_ACCESS,
        false,
        &authority,
        |e| der(&e.authority_info_access().unwrap().unwrap()),
    );
    let descriptions =
        [AccessDescription { access_method: oid::ID_AD_CA_REPOSITORY, access_location: location }];
    let subject = SubjectInfoAccess::from_slice(&descriptions);
    step_writes(
        |b| b.with_subject_info_access(&subject),
        oid::ID_PE_SUBJECT_INFO_ACCESS,
        false,
        &subject,
        |e| der(&e.subject_info_access().unwrap().unwrap()),
    );
}

/// And for a CRL and its entries: critical for Sections 5.2.4, 5.2.5 and 5.3.3, not for
/// 5.2.3, 5.3.1 and 5.3.2.
#[test]
fn crl_steps_with_a_fixed_flag() {
    let number = CRLNumber(Int::new(&[0x12, 0x34]).unwrap());
    step_writes(
        |b| b.with_crl_number(&number),
        oid::ID_CE_CRL_NUMBER,
        false,
        &number,
        |e| der(&e.crl_number().unwrap().unwrap()),
    );
    step_writes(
        |b| b.with_delta_crl_indicator(&number),
        oid::ID_CE_DELTA_CRL_INDICATOR,
        true,
        &number,
        |e| der(&e.delta_crl_indicator().unwrap().unwrap()),
    );
    let names = [GeneralName::DNSName(IA5String::new("crl.example.org").unwrap())];
    let names = GeneralNames(SequenceOf::from_slice(&names));
    let mut point = IssuingDistributionPoint::new(DistributionPointName::FullName(names.clone()));
    point.indirect_crl = true;
    step_writes(
        |b| b.with_issuing_distribution_point(&point),
        oid::ID_CE_ISSUING_DISTRIBUTION_POINT,
        true,
        &point,
        |e| der(&e.issuing_distribution_point().unwrap().unwrap()),
    );
    step_writes(
        |b| b.with_reason_code(CRLReason::KeyCompromise),
        oid::ID_CE_CRL_REASONS,
        false,
        &CRLReason::KeyCompromise,
        |e| der(&e.reason_code().unwrap().unwrap()),
    );
    let read = ExtensionsBuilder::new(&mut [0u8; 32])
        .with_reason_code(CRLReason::CACompromise)
        .finish()
        .unwrap()
        .reason_code();
    assert_eq!(read.unwrap(), Some(CRLReason::CACompromise));
    let date = InvalidityDate(GeneralizedTime::new(2026, 12, 14, 9, 30, 0, 0).unwrap());
    step_writes(
        |b| b.with_invalidity_date(&date),
        oid::ID_CE_INVALIDITY_DATE,
        false,
        &date,
        |e| der(&e.invalidity_date().unwrap().unwrap()),
    );
    step_writes(
        |b| b.with_certificate_issuer(&names),
        oid::ID_CE_CERTIFICATE_ISSUER,
        true,
        &names,
        |e| der(&e.certificate_issuer().unwrap().unwrap()),
    );
}

#[test]
fn has_does_not_depend_on_where_an_undecodable_purpose_is() {
    // SEQUENCE { OID 1.3.6.1.5.5.7.3.1 (id-kp-serverAuth), INTEGER 7 }, and the two swapped.
    const SERVER_AUTH: [u8; 10] = [0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
    const INTEGER: [u8; 3] = [0x02, 0x01, 0x07];
    let list = |parts: [&[u8]; 2]| [&[0x30, 13][..], parts[0], parts[1]].concat();

    for der in [list([&SERVER_AUTH, &INTEGER]), list([&INTEGER, &SERVER_AUTH])] {
        let usage: ExtendedKeyUsage<'_> = decode_from_slice(&der, &Config::DER).unwrap();
        assert!(matches!(usage.has(&oid::ID_KP_SERVER_AUTH), Err(PKIXError::ASN1(_))));
        assert!(matches!(usage.has(&oid::ID_KP_CLIENT_AUTH), Err(PKIXError::ASN1(_))));
    }

    let der = [&[0x30, 10][..], &SERVER_AUTH].concat();
    let usage: ExtendedKeyUsage<'_> = decode_from_slice(&der, &Config::DER).unwrap();
    assert_eq!(usage.has(&oid::ID_KP_SERVER_AUTH), Ok(true));
    assert_eq!(usage.has(&oid::ID_KP_CLIENT_AUTH), Ok(false));
}
