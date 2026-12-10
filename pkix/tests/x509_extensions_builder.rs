//! `ExtensionsBuilder` against `Extensions::from_slice` over the per-type `to_extension`s.

use bouncycastle_pkix::PkixError;
use bouncycastle_pkix::asn1::{ErrorKind, Ia5String, OctetString, SequenceOf, encode_to_slice};
use bouncycastle_pkix::x509::{
    AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, Extension, Extensions,
    ExtensionsBuilder, GeneralName, GeneralNames, KeyUsage, oid,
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
    let names = [GeneralName::DnsName(Ia5String::new("example.org").unwrap())];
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

fn kind(result: Result<Extensions<'_>, PkixError>) -> ErrorKind {
    match result {
        Err(PkixError::Asn1(e)) => e.kind().clone(),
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
            matches!(&result, Err(PkixError::Asn1(e)) if matches!(e.kind(), ErrorKind::InsufficientSize { .. })),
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
