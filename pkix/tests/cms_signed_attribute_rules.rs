//! What RFC 5652 has a signer's signed attributes hold, on messages whose signature is
//! good: one content-type, one message-digest and at most one signing-time (Sections 11.1
//! to 11.3), and the attributes themselves whenever the content is not `id-data` (Section
//! 5.3).
#![cfg(all(feature = "ecdsa", feature = "std"))]

#[path = "tsp_common/mod.rs"]
mod tsp_common;

use bouncycastle_core::traits::HashOneShot;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_pkix::asn1::OID;
use bouncycastle_pkix::cms::{
    CMSError, ContentInfo, SignedDataStreamReader, StreamEvent, oid as cms_oid,
};
use bouncycastle_pkix::operator::KeyVerifierProvider;
use tsp_common::{Handmade, Tsa, attribute, handmade_token, oid, tlv};

const CONTENT: &[u8] = b"the content";

fn message(tsa: &Tsa, e_content_type: OID<'static>, attributes: Option<Vec<Vec<u8>>>) -> Vec<u8> {
    let parts = Handmade { e_content_type, content: Some(CONTENT), attributes, signers: 1 };
    handmade_token(tsa, &parts)
}

/// The one signer of `message`, verified from the whole message and from it as a stream.
fn verified(tsa: &Tsa, message: &[u8]) -> [Result<(), CMSError>; 2] {
    let provider = KeyVerifierProvider::new(&tsa.pk);
    let info = ContentInfo::from_ber(message, &mut []).unwrap();
    let signed = info.signed_data().unwrap();
    let signer = signed.signers().next().unwrap().unwrap();
    let whole = signed.verify_signer(&signer, &provider);

    let mut scratch = vec![0u8; 4096];
    let mut reader = SignedDataStreamReader::new(&mut scratch);
    let mut at = 0;
    loop {
        let step = reader.step(&message[at..], true).unwrap();
        at += step.consumed;
        if matches!(step.event, StreamEvent::End) {
            break;
        }
    }
    let trailer = reader.trailer().unwrap();
    let signer = trailer.signers().next().unwrap().unwrap();
    [whole, reader.verify_signer(&signer, &provider)]
}

fn digest_attribute(content: &[u8]) -> Vec<u8> {
    attribute(&cms_oid::ID_MESSAGE_DIGEST, &tlv(0x04, &SHA256::hash(content)))
}

#[test]
fn a_second_message_digest_is_refused() {
    let tsa = tsp_common::tsa();
    assert_eq!(verified(&tsa, &message(&tsa, cms_oid::ID_DATA, Some(vec![]))), [Ok(()), Ok(())]);

    let repeated = || Err(CMSError::RepeatedAttribute("message-digest"));
    // The same digest again, and digests of other content that sort on either side of it.
    let mut others = vec![digest_attribute(CONTENT)];
    let right = digest_attribute(CONTENT);
    let mut sides = [false; 2];
    for n in 0u8..=255 {
        let other = digest_attribute(&[n]);
        let side = usize::from(other > right);
        if !sides[side] {
            sides[side] = true;
            others.push(other);
        }
    }
    assert_eq!(sides, [true; 2]);
    for other in others {
        let message = message(&tsa, cms_oid::ID_DATA, Some(vec![other]));
        assert_eq!(verified(&tsa, &message), [repeated(), repeated()]);
    }
}

#[test]
fn a_second_content_type_is_refused() {
    let tsa = tsp_common::tsa();
    let repeated = || Err(CMSError::RepeatedAttribute("content-type"));
    // The content's own type again, one that sorts after it and one that sorts before.
    for other in [cms_oid::ID_DATA, cms_oid::ID_SIGNED_DATA] {
        let second = attribute(&cms_oid::ID_CONTENT_TYPE, &oid(&other));
        let message = message(&tsa, cms_oid::ID_DATA, Some(vec![second]));
        assert_eq!(verified(&tsa, &message), [repeated(), repeated()], "{other:?}");
    }
    let second = attribute(&cms_oid::ID_CONTENT_TYPE, &oid(&cms_oid::ID_DATA));
    let message = message(&tsa, cms_oid::ID_SIGNED_DATA, Some(vec![second]));
    assert_eq!(verified(&tsa, &message), [repeated(), repeated()]);
}

#[test]
fn a_second_signing_time_is_refused() {
    let tsa = tsp_common::tsa();
    let time = |text: &[u8]| attribute(&cms_oid::ID_SIGNING_TIME, &tlv(0x17, text));
    let signing_time = |message: &[u8]| {
        let info = ContentInfo::from_ber(message, &mut []).unwrap();
        let signed = info.signed_data().unwrap();
        let signer = signed.signers().next().unwrap().unwrap();
        signer.signed_attrs.as_ref().unwrap().signing_time().map(|time| time.is_some())
    };

    assert_eq!(signing_time(&message(&tsa, cms_oid::ID_DATA, Some(vec![]))), Ok(false));
    let one = message(&tsa, cms_oid::ID_DATA, Some(vec![time(b"261215093000Z")]));
    assert_eq!(signing_time(&one), Ok(true));
    assert_eq!(verified(&tsa, &one), [Ok(()), Ok(())]);

    let repeated = || CMSError::RepeatedAttribute("signing-time");
    let two = vec![time(b"261215093000Z"), time(b"261215093001Z")];
    let two = message(&tsa, cms_oid::ID_DATA, Some(two));
    assert_eq!(signing_time(&two), Err(repeated()));
    assert_eq!(verified(&tsa, &two), [Err(repeated()), Err(repeated())]);

    // "A signing-time attribute MUST have a single attribute value", a Time.
    let values = [tlv(0x17, b"261215093000Z"), tlv(0x17, b"261215093001Z")].concat();
    let two_values = vec![attribute(&cms_oid::ID_SIGNING_TIME, &values)];
    let two_values = message(&tsa, cms_oid::ID_DATA, Some(two_values));
    let count = || CMSError::AttributeValueCount;
    assert_eq!(signing_time(&two_values), Err(count()));
    assert_eq!(verified(&tsa, &two_values), [Err(count()), Err(count())]);
    let no_time = vec![attribute(&cms_oid::ID_SIGNING_TIME, &tlv(0x04, b"261215093000Z"))];
    let no_time = message(&tsa, cms_oid::ID_DATA, Some(no_time));
    assert!(matches!(signing_time(&no_time), Err(CMSError::ASN1(_))));
    assert!(matches!(verified(&tsa, &no_time), [Err(CMSError::ASN1(_)), Err(CMSError::ASN1(_))]));
}

#[test]
fn content_that_is_not_data_needs_signed_attributes() {
    let tsa = tsp_common::tsa();
    // With them, any content type verifies.
    for e_content_type in [cms_oid::ID_DATA, cms_oid::ID_ENCRYPTED_DATA] {
        let message = message(&tsa, e_content_type, Some(vec![]));
        assert_eq!(verified(&tsa, &message), [Ok(()), Ok(())]);
    }
    // Without them the signature is over the content, which the whole message's verifier
    // takes for `id-data` alone; the stream's has only the content's digest.
    let none = || Err(CMSError::NoSignedAttributes);
    let data = message(&tsa, cms_oid::ID_DATA, None);
    assert_eq!(verified(&tsa, &data), [Ok(()), none()]);
    let other = message(&tsa, cms_oid::ID_ENCRYPTED_DATA, None);
    assert_eq!(verified(&tsa, &other), [none(), none()]);
}
