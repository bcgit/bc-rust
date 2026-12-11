//! What the parser refuses, on hand-assembled DER.

#[path = "cms_common/mod.rs"]
mod common;

use bouncycastle_pkix::asn1::ErrorKind;
use bouncycastle_pkix::cms::{CmsError, ContentInfo, SignedAttributes, SignerIdentifier, oid};
use bouncycastle_pkix::x509::oid as x509_oid;
use common::{algorithm, oid as oid_tlv, seq, set, tlv};

/// A SignedData around `signer`, with the content "x".
fn message(signer: &[u8]) -> Vec<u8> {
    let signed_data = seq(&[
        &tlv(0x02, &[1]),
        &tlv(0x31, &[]),
        &seq(&[&oid_tlv(oid::ID_DATA.as_bytes()), &tlv(0xA0, &tlv(0x04, b"x"))]),
        &set(&[signer]),
    ]);
    seq(&[&oid_tlv(oid::ID_SIGNED_DATA.as_bytes()), &tlv(0xA0, &signed_data)])
}

fn issuer_and_serial() -> Vec<u8> {
    let cn = seq(&[&oid_tlv(x509_oid::ID_AT_COMMON_NAME.as_bytes()), &tlv(0x0C, b"CA")]);
    seq(&[&seq(&[&set(&[&cn])]), &tlv(0x02, &[0x07])])
}

fn signer(version: u8, sid: &[u8], attrs: Option<&[u8]>) -> Vec<u8> {
    let mut parts: Vec<Vec<u8>> = vec![
        tlv(0x02, &[version]),
        sid.to_vec(),
        algorithm(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]),
    ];
    if let Some(contents) = attrs {
        parts.push(tlv(0xA0, contents));
    }
    parts.push(algorithm(x509_oid::ECDSA_WITH_SHA256.as_bytes()));
    parts.push(tlv(0x04, &[0x30, 0x00]));
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    seq(&refs)
}

fn attribute(id: &[u8], values: &[&[u8]]) -> Vec<u8> {
    seq(&[&oid_tlv(id), &set(values)])
}

fn kind(result: Result<ContentInfo<'_>, CmsError>) -> ErrorKind {
    match result {
        Err(CmsError::Asn1(e)) => e.kind().clone(),
        other => panic!("expected an ASN.1 error, got {other:?}"),
    }
}

#[test]
fn another_content_type_is_not_signed_data() {
    let der = seq(&[&oid_tlv(oid::ID_DATA.as_bytes()), &tlv(0xA0, &tlv(0x04, b"x"))]);
    let info = ContentInfo::from_ber(&der, &mut []).unwrap();
    assert_eq!(info.content_type, oid::ID_DATA);
    assert_eq!(info.signed_data().err(), Some(CmsError::NotSignedData));
    let mut trailing = der.clone();
    trailing.push(0);
    assert_eq!(kind(ContentInfo::from_ber(&trailing, &mut [])), ErrorKind::TrailingData);
}

#[test]
fn the_signer_version_must_match_its_identifier() {
    let by_ias = issuer_and_serial();
    let by_ski = tlv(0x80, &[0xAB, 0xCD]);
    let good = message(&signer(1, &by_ias, None));
    let signed = ContentInfo::from_ber(&good, &mut []).unwrap().signed_data().unwrap();
    let s = signed.signers().next().unwrap().unwrap();
    assert!(matches!(s.sid, SignerIdentifier::IssuerAndSerialNumber(_)));
    let good = message(&signer(3, &by_ski, None));
    let signed = ContentInfo::from_ber(&good, &mut []).unwrap().signed_data().unwrap();
    let s = signed.signers().next().unwrap().unwrap();
    assert!(
        matches!(&s.sid, SignerIdentifier::SubjectKeyIdentifier(ski) if ski.as_bytes() == [0xAB, 0xCD])
    );
    // The sets are lazy: the mismatch surfaces when the signer is read.
    for bad in [message(&signer(3, &by_ias, None)), message(&signer(1, &by_ski, None))] {
        let signed = ContentInfo::from_ber(&bad, &mut []).unwrap().signed_data().unwrap();
        let err = signed.signers().next().unwrap().unwrap_err();
        assert_eq!(*err.kind(), ErrorKind::ConstraintViolated);
    }
}

#[test]
fn signed_attributes_must_be_non_empty_sorted_and_single_valued() {
    let by_ias = issuer_and_serial();
    let content_type =
        attribute(oid::ID_CONTENT_TYPE.as_bytes(), &[&oid_tlv(oid::ID_DATA.as_bytes())]);
    let message_digest = attribute(oid::ID_MESSAGE_DIGEST.as_bytes(), &[&tlv(0x04, &[0u8; 32])]);
    // Empty.
    let der = message(&signer(1, &by_ias, Some(&[])));
    let signed = ContentInfo::from_ber(&der, &mut []).unwrap().signed_data().unwrap();
    assert_eq!(
        *signed.signers().next().unwrap().unwrap_err().kind(),
        ErrorKind::ConstraintViolated
    );
    // Unsorted: the longer encoding first.
    let unsorted = [message_digest.clone(), content_type.clone()].concat();
    let der = message(&signer(1, &by_ias, Some(&unsorted)));
    // They are taken in the order they have, and it is their DER form, in order, that a
    // signature is over.
    let signed = ContentInfo::from_ber(&der, &mut []).unwrap().signed_data().unwrap();
    let s = signed.signers().next().unwrap().unwrap();
    let attributes = s.signed_attrs.as_ref().unwrap();
    assert!(!attributes.is_der_form());
    let mut in_order = vec![0u8; unsorted.len() + 2];
    attributes.der_for_signature(&mut in_order).unwrap();
    assert_eq!(in_order, set(&[&content_type, &message_digest]));
    // Sorted and complete.
    let sorted = [content_type.clone(), message_digest.clone()].concat();
    let der = message(&signer(1, &by_ias, Some(&sorted)));
    let signed = ContentInfo::from_ber(&der, &mut []).unwrap().signed_data().unwrap();
    let s = signed.signers().next().unwrap().unwrap();
    let attributes = s.signed_attrs.as_ref().unwrap();
    assert_eq!(attributes.content_type().unwrap(), oid::ID_DATA);
    assert_eq!(attributes.message_digest().unwrap().as_bytes(), &[0u8; 32]);
    assert!(attributes.get(&oid::ID_SIGNING_TIME).unwrap().is_none());
    // der_for_signature needs the SET header and the contents.
    let mut small = vec![0u8; sorted.len()];
    assert!(matches!(attributes.der_for_signature(&mut small), Err(CmsError::Asn1(_))));
    let mut enough = vec![0u8; sorted.len() + 2];
    assert_eq!(attributes.der_for_signature(&mut enough).unwrap(), sorted.len() + 2);
    assert_eq!(enough, set(&[&sorted]));
    // Two values in the content-type attribute, and a missing message digest.
    let two = attribute(
        oid::ID_CONTENT_TYPE.as_bytes(),
        &[&oid_tlv(oid::ID_DATA.as_bytes()), &oid_tlv(oid::ID_SIGNED_DATA.as_bytes())],
    );
    let only_two = [two, message_digest].concat();
    let der = message(&signer(1, &by_ias, Some(&only_two)));
    let signed = ContentInfo::from_ber(&der, &mut []).unwrap().signed_data().unwrap();
    let s = signed.signers().next().unwrap().unwrap();
    let attributes = s.signed_attrs.as_ref().unwrap();
    assert_eq!(attributes.content_type().err(), Some(CmsError::AttributeValueCount));
    let der = message(&signer(1, &by_ias, Some(&content_type)));
    let signed = ContentInfo::from_ber(&der, &mut []).unwrap().signed_data().unwrap();
    let s = signed.signers().next().unwrap().unwrap();
    let attributes = s.signed_attrs.as_ref().unwrap();
    assert_eq!(
        attributes.message_digest().err(),
        Some(CmsError::MissingAttribute("message-digest"))
    );
    // A content-type whose value is not an OBJECT IDENTIFIER.
    let wrong =
        [attribute(oid::ID_CONTENT_TYPE.as_bytes(), &[&tlv(0x04, b"x")]), message_digest_copy()]
            .concat();
    let der = message(&signer(1, &by_ias, Some(&wrong)));
    let signed = ContentInfo::from_ber(&der, &mut []).unwrap().signed_data().unwrap();
    let s = signed.signers().next().unwrap().unwrap();
    assert!(matches!(s.signed_attrs.as_ref().unwrap().content_type(), Err(CmsError::Asn1(_))));
    let _: Option<&SignedAttributes<'_>> = s.signed_attrs.as_ref();
}

fn message_digest_copy() -> Vec<u8> {
    attribute(oid::ID_MESSAGE_DIGEST.as_bytes(), &[&tlv(0x04, &[0u8; 32])])
}

#[test]
fn a_version_above_5_is_refused() {
    let signed_data = seq(&[
        &tlv(0x02, &[6]),
        &tlv(0x31, &[]),
        &seq(&[&oid_tlv(oid::ID_DATA.as_bytes())]),
        &tlv(0x31, &[]),
    ]);
    let der = seq(&[&oid_tlv(oid::ID_SIGNED_DATA.as_bytes()), &tlv(0xA0, &signed_data)]);
    let info = ContentInfo::from_ber(&der, &mut []).unwrap();
    assert!(matches!(info.signed_data(), Err(CmsError::Asn1(_))));
    // Version 3, no signers, no content: the degenerate case decodes.
    let signed_data = seq(&[
        &tlv(0x02, &[3]),
        &tlv(0x31, &[]),
        &seq(&[&oid_tlv(oid::ID_DATA.as_bytes())]),
        &tlv(0x31, &[]),
    ]);
    let der = seq(&[&oid_tlv(oid::ID_SIGNED_DATA.as_bytes()), &tlv(0xA0, &signed_data)]);
    let signed = ContentInfo::from_ber(&der, &mut []).unwrap().signed_data().unwrap();
    assert_eq!(signed.version, 3);
    assert_eq!(signed.content(), None);
    assert_eq!(signed.signers().count(), 0);
    assert_eq!(signed.certificates().count(), 0);
}
