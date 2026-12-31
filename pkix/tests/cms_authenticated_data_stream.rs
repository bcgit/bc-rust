//! Authenticated-data written and read a piece at a time: round trips with and without
//! authenticated attributes, carried and detached, each form read by the other reader,
//! and what is refused.

#![cfg(all(feature = "alloc", feature = "aes", feature = "pbe"))]

#[path = "ber_common/mod.rs"]
mod ber_common;
#[path = "cms_common/mod.rs"]
mod common;

use bouncycastle_core::errors::{MACError, SymmetricCipherError};
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_digest::sha2::{SHA256, SHA384, SHA512};
use bouncycastle_digest::sha3::SHA3_512;
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{ErrorKind, OctetString};
use bouncycastle_pkix::cms::{
    AuthenticatedAttributes, AuthenticatedDataBuilder, AuthenticatedDataStreamReader, CMSError,
    ContentInfo, EncodedAttribute, RecipientIdentifier, SEGMENT_OVERHEAD, StreamEvent, oid,
};
use bouncycastle_pkix::operator::Password;
use bouncycastle_pkix::operator::aes::AESKeyWrap;
use bouncycastle_pkix::operator::mac::{
    HMACInputVerifier, HMACInputVerifierProvider, HMACOutputCalculator, ID_HMAC_SHA1,
    ID_HMAC_WITH_SHA1, ID_HMAC_WITH_SHA256, InputMACVerifierProvider, MACCalculator, MACHash,
    OutputMACCalculator,
};
use bouncycastle_pkix::operator::pbe::{PBKDF2_PWRI_KEK_AES256KeyWrapper, PBKDF2KeyUnwrapper};
use bouncycastle_pkix::x509::{AlgorithmIdentifier, AlgorithmParameters};
use bouncycastle_rng::DefaultRNG;
use common::{seq, tlv};

/// Of 14 octets or more, which a wrapper needs where `bouncycastle-digest` is built with
/// its `fips` feature.
const PASSWORD: &str = "correct horse battery staple";

fn key_wrap() -> AESKeyWrap<16> {
    let kek = KeyMaterial::<16>::from_bytes_as_type(&[7; 16], KeyType::SymmetricCipherKey).unwrap();
    AESKeyWrap::<16>::from_key_material(&kek).unwrap()
}

fn content(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 5 + i / 253) as u8).collect()
}

/// How a message is made.
#[derive(Clone, Default)]
struct Shape<'a> {
    attributes: Option<AuthenticatedAttributes<'a>>,
    detached: bool,
    content_type: Option<bouncycastle_pkix::asn1::OID<'static>>,
}

fn with_attributes() -> Shape<'static> {
    Shape { attributes: Some(AuthenticatedAttributes::new()), ..Shape::default() }
}

fn builder_for<'s, H: MACHash>(
    scratch: &'s mut [u8],
    shape: &Shape<'s>,
) -> AuthenticatedDataBuilder<'s, HMACOutputCalculator<H>, 1> {
    let mut rng = DefaultRNG::default();
    let calculator = HMACOutputCalculator::<H>::new(&mut rng).unwrap();
    let mut builder = AuthenticatedDataBuilder::<_, 1>::new_bounded(scratch, calculator);
    if let Some(attributes) = &shape.attributes {
        builder = builder.with_attributes(attributes.clone());
    }
    if let Some(content_type) = &shape.content_type {
        builder = builder.with_content_type(content_type.clone());
    }
    if shape.detached {
        builder = builder.detached();
    }
    builder.add_kek_recipient(b"kek-1", &key_wrap(), &mut rng).unwrap();
    builder
}

/// A message written `piece` octets of content at a time.
fn write<H: MACHash>(content: &[u8], piece: usize, shape: &Shape<'_>) -> Vec<u8> {
    let mut scratch = [0u8; 512];
    let builder = builder_for::<H>(&mut scratch, shape);
    let mut message = Vec::new();
    let mut out = vec![0u8; 512 + piece + SEGMENT_OVERHEAD];
    let (len, mut writer) = builder.start_stream_out(&mut out).unwrap();
    message.extend_from_slice(&out[..len]);
    for part in content.chunks(piece) {
        if shape.detached {
            assert_eq!(writer.update_out(part, &mut out), Err(CMSError::ContentNotDetached));
            writer.authenticate_content(part);
        } else {
            let len = writer.update_out(part, &mut out).unwrap();
            assert!(len <= part.len() + SEGMENT_OVERHEAD);
            message.extend_from_slice(&out[..len]);
        }
    }
    let mut finish = vec![0xAAu8; writer.finish_len().unwrap()];
    let len = writer.finish_out(&mut finish).unwrap();
    message.extend_from_slice(&finish[..len]);
    message
}

/// Steps `reader` over `message`, `feed` octets arriving at a time, as far as the header
/// or the end, handing the content to `on_content`. Returns where it got to.
fn drive(
    reader: &mut AuthenticatedDataStreamReader<'_>,
    message: &[u8],
    feed: usize,
    from: usize,
    until_header: bool,
    mut on_content: impl FnMut(&mut AuthenticatedDataStreamReader<'_>, &[u8]),
) -> Result<usize, CMSError> {
    let mut start = from;
    let mut end = (start + feed).min(message.len());
    loop {
        let step = reader.step(&message[start..end], end == message.len())?;
        start += step.consumed;
        match step.event {
            StreamEvent::NeedMore { at_least } => {
                assert!(end < message.len(), "more is wanted than there is");
                end = (start + at_least.max(end - start + feed)).min(message.len());
            }
            StreamEvent::Header if until_header => return Ok(start),
            StreamEvent::Header => panic!("a second header"),
            StreamEvent::Content(piece) => on_content(reader, piece),
            StreamEvent::End => return Ok(start),
        }
    }
}

/// Reads `message`, `feed` octets arriving at a time, with `detached` its content if it
/// carries none; returns the content it carried.
fn read(message: &[u8], feed: usize, detached: Option<&[u8]>) -> Result<Vec<u8>, CMSError> {
    let mut scratch = [0u8; 1024];
    let mut reader = AuthenticatedDataStreamReader::new(&mut scratch);
    let at = drive(&mut reader, message, feed, 0, true, |_, _| panic!("content first"))?;
    let mut verifier = {
        let header = reader.header()?;
        assert_eq!(header.recipients().count(), 1);
        assert_eq!(header.password_recipients().count(), 0);
        assert_eq!(header.recipient_for_kek(b"kek-2").unwrap_err(), CMSError::NoRecipient);
        let named = RecipientIdentifier::SubjectKeyIdentifier(OctetString::new(b"kek-1"));
        assert_eq!(header.recipient_for(&named).unwrap_err(), CMSError::NoRecipient);
        let recipient = header.recipient_for_kek(b"kek-1")?;
        header.verifier(&recipient, &key_wrap())?
    };
    let mut carried = Vec::new();
    let at = drive(&mut reader, message, feed, at, false, |reader, piece| {
        reader.update(&mut verifier, piece);
        carried.extend_from_slice(piece);
    })?;
    assert_eq!(at, message.len());
    if let Some(content) = detached {
        assert!(carried.is_empty());
        for piece in content.chunks(feed) {
            reader.update(&mut verifier, piece);
        }
    }
    reader.finish(verifier)?;
    Ok(carried)
}

/// Verifies `message` whole, as the KEK recipient.
fn verify_whole(message: &[u8], detached: Option<&[u8]>) -> Result<Vec<u8>, CMSError> {
    let mut scratch = Vec::new();
    let info = ContentInfo::from_ber_vec_backed(message, &mut scratch)?;
    let data = info.authenticated_data()?;
    let recipient = data.recipient_for_kek(b"kek-1")?;
    match detached {
        Some(content) => {
            data.verify_detached(content, &recipient, &key_wrap()).map(|()| Vec::new())
        }
        None => data.verify(&recipient, &key_wrap()).map(<[u8]>::to_vec),
    }
}

fn mac_failed<T: core::fmt::Debug>(result: Result<T, CMSError>) {
    assert!(
        matches!(result, Err(CMSError::PKIX(PKIXError::MAC(MACError::VerificationFailed)))),
        "{result:?}"
    );
}

fn constraint_violated<T: core::fmt::Debug>(result: Result<T, CMSError>) {
    match result {
        Err(CMSError::ASN1(e)) => assert_eq!(*e.kind(), ErrorKind::ConstraintViolated),
        other => panic!("{other:?}"),
    }
}

#[test]
fn messages_round_trip_with_and_without_attributes() {
    let value = tlv(0x0c, b"a note");
    let extra = [EncodedAttribute::new(oid::ID_SIGNING_TIME, &value)];
    let more = AuthenticatedAttributes::new()
        .without_algorithm_protection()
        .with_authenticated(&extra)
        .with_unauthenticated(&extra);
    let shapes = [
        Shape::default(),
        with_attributes(),
        Shape { attributes: Some(more), ..Shape::default() },
        Shape { content_type: Some(oid::ID_SIGNED_DATA), ..Shape::default() },
    ];
    for len in [0, 1, 15, 16, 17, 1000, 70_001] {
        let content = content(len);
        for (piece, feed) in [(1, 1), (7, 3), (16, 16), (100, 4096), (65_536, 70_000)] {
            if len > 2000 && piece < 16 {
                continue;
            }
            for shape in &shapes {
                let message = write::<SHA256>(&content, piece, shape);
                assert_eq!(read(&message, feed, None).unwrap(), content, "{len} {piece} {feed}");
                // What a stream wrote is BER the whole-message reader takes.
                assert_eq!(verify_whole(&message, None).unwrap(), content);

                let shape = Shape { detached: true, ..shape.clone() };
                let message = write::<SHA512>(&content, piece, &shape);
                assert_eq!(read(&message, feed, Some(&content)).unwrap(), b"");
                verify_whole(&message, Some(&content)).unwrap();
            }
        }
    }
    let content = content(1 << 20);
    let message = write::<SHA3_512>(&content, 1024, &with_attributes());
    assert_eq!(read(&message, 1024, None).unwrap(), content);
    let message = write::<SHA384>(&content, 4096, &Shape::default());
    assert_eq!(read(&message, 512, None).unwrap(), content);
}

/// A message written whole is DER, which the stream reader takes, and so is one in BER
/// with its attributes not in DER.
#[test]
fn the_stream_reader_takes_what_the_builder_wrote_whole() {
    let content = content(300);
    for shape in [Shape::default(), with_attributes()] {
        for detached in [false, true] {
            let shape = Shape { detached, ..shape.clone() };
            let mut scratch = [0u8; 1024];
            let der = builder_for::<SHA256>(&mut scratch, &shape).finish(&content).unwrap();
            let external = detached.then_some(&content[..]);
            let carried = if detached { &[][..] } else { &content[..] };
            for feed in [1, 5, 4096] {
                assert_eq!(read(&der, feed, external).unwrap(), carried);
                let ber = ber_common::ber_of(&der);
                assert_eq!(read(&ber, feed, external).unwrap(), carried);
            }
        }
    }
}

#[test]
fn an_altered_stream_is_refused() {
    let content = content(100);
    for shape in [Shape::default(), with_attributes()] {
        let attributes = shape.attributes.is_some();
        let message = write::<SHA256>(&content, 40, &shape);
        assert_eq!(read(&message, 16, None).unwrap(), content);
        let at = message.windows(8).position(|w| w == &content[..8]).unwrap();
        // The content.
        let mut altered = message.clone();
        altered[at + 3] ^= 1;
        let refused = read(&altered, 16, None);
        if attributes {
            assert_eq!(refused.unwrap_err(), CMSError::MessageDigestMismatch);
        } else {
            mac_failed(refused);
        }
        // The MAC, whose last octet is the seventh from the end.
        let mut altered = message.clone();
        let last = altered.len() - 7;
        altered[last] ^= 1;
        mac_failed(read(&altered, 16, None));
        // Detached, with other content.
        let shape = Shape { detached: true, ..shape.clone() };
        let message = write::<SHA256>(&content, 40, &shape);
        let refused = read(&message, 16, Some(b"other content"));
        if attributes {
            assert_eq!(refused.unwrap_err(), CMSError::MessageDigestMismatch);
        } else {
            mac_failed(refused);
        }
    }

    // An attribute of the caller's, under the MAC alone.
    let value = tlv(0x0c, b"a note");
    let extra = [EncodedAttribute::new(oid::ID_SIGNING_TIME, &value)];
    let attributes = AuthenticatedAttributes::new().with_authenticated(&extra);
    let shape = Shape { attributes: Some(attributes), ..Shape::default() };
    let message = write::<SHA256>(&content, 40, &shape);
    let at = message.windows(6).position(|w| w == b"a note").unwrap();
    let mut altered = message.clone();
    altered[at] ^= 1;
    mac_failed(read(&altered, 16, None));

    // Cut short anywhere, the message is not read to its end.
    let message = write::<SHA256>(&content, 40, &with_attributes());
    for cut in [1, 20, message.len() / 2, message.len() - 1] {
        assert!(matches!(read(&message[..cut], 16, None), Err(CMSError::ASN1(_))), "{cut}");
    }
}

/// The checks of the whole-message reader, at the header or at the end.
#[test]
fn what_the_fields_must_be_is_checked() {
    let content = content(50);
    // The members of AuthenticatedData in a DER message with attributes, by place.
    let (version, mac_algorithm, digest_algorithm, encap, auth_attrs) = (0, 2, 3, 4, 5);
    let replace = |message: &[u8], place: usize, new: &dyn Fn(&[u8]) -> Vec<u8>| {
        ber_common::replace_member(message, &[1, 0, place], new)
    };
    let mut scratch = [0u8; 1024];
    let message = builder_for::<SHA256>(&mut scratch, &with_attributes()).finish(&content).unwrap();
    assert_eq!(read(&message, 9, None).unwrap(), content);

    // The version is as written, which nothing authenticates, and an originator's
    // certificate that is not one does not stop the recipient.
    let altered = replace(&message, version, &|_| vec![0x02, 0x01, 0x01]);
    assert_eq!(read(&altered, 9, None).unwrap(), content);
    let other = tlv(0xa3, &common::oid(&[0x2a, 0x03]));
    let not_a_certificate = seq(&[&[0x02, 0x01, 0x00]]);
    for certificate in [&other, &not_a_certificate] {
        let info = tlv(0xa0, &tlv(0xa0, certificate));
        for stated in [0u8, 1, 3] {
            let altered =
                replace(&message, version, &|_| [&[0x02, 0x01, stated][..], &info].concat());
            assert_eq!(read(&altered, 9, None).unwrap(), content);
            assert_eq!(verify_whole(&altered, None).unwrap(), content);
        }
    }
    // The content's type.
    let other_type = |info: &[u8]| {
        let (_, contents, _) = common::split(info);
        let (_, _, content) = common::split(contents);
        seq(&[&common::oid(&[0x2a, 0x03, 0x04]), content])
    };
    let altered = replace(&message, encap, &other_type);
    assert_eq!(read(&altered, 9, None).unwrap_err(), CMSError::ContentTypeMismatch);
    // The algorithm protection attribute against the MAC algorithm.
    let hmac_sha512 = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x0b];
    let altered =
        replace(&message, mac_algorithm, &|_| seq(&[&common::oid(&hmac_sha512), &[5, 0]]));
    assert_eq!(read(&altered, 9, None).unwrap_err(), CMSError::AlgorithmProtectionMismatch);
    // A MAC algorithm that is not served, when the verifier is asked for.
    let hmac_md5 = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x08, 0x01, 0x01];
    let altered = replace(&message, mac_algorithm, &|_| seq(&[&common::oid(&hmac_md5)]));
    assert_eq!(read(&altered, 9, None).unwrap_err(), CMSError::PKIX(PKIXError::AlgorithmMismatch));
    // SHA-1 beside HMAC with SHA-256, when the verifier is asked for.
    let sha1 = common::oid(&[0x2b, 0x0e, 0x03, 0x02, 0x1a]);
    let altered = replace(&message, digest_algorithm, &|_| tlv(0xa1, &sha1));
    assert_eq!(read(&altered, 9, None).unwrap_err(), CMSError::DigestAlgorithmMismatch);
    // A digest algorithm that is served to no provider, SHAKE256, at the header; the
    // reader then refuses every step.
    let shake256 = common::oid(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0c]);
    let altered = replace(&message, digest_algorithm, &|_| tlv(0xa1, &shake256));
    let mut scratch = [0u8; 1024];
    let mut reader = AuthenticatedDataStreamReader::new(&mut scratch);
    assert_eq!(reader.step(&altered, true).unwrap_err(), CMSError::DigestAlgorithmMismatch);
    assert!(matches!(reader.step(&altered, true), Err(CMSError::ASN1(_))));
    // One of digestAlgorithm and authAttrs without the other.
    let altered = replace(&message, digest_algorithm, &|_| Vec::new());
    constraint_violated(read(&altered, 9, None));
    let altered = replace(&message, auth_attrs, &|_| Vec::new());
    constraint_violated(read(&altered, 9, None));

    // Content that is not id-data without attributes.
    let mut scratch = [0u8; 1024];
    let message = builder_for::<SHA256>(&mut scratch, &Shape::default()).finish(&content).unwrap();
    let altered = replace(&message, 3, &other_type);
    assert_eq!(read(&altered, 9, None).unwrap_err(), CMSError::NoAuthenticatedAttributes);

    // Another content type, and the end asked for before it is reached.
    let mut scratch = [0u8; 1024];
    let mut reader = AuthenticatedDataStreamReader::new(&mut scratch);
    let signed =
        [&[0x30, 0x80][..], &common::oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02])]
            .concat();
    assert_eq!(reader.step(&signed, false).unwrap_err(), CMSError::NotAuthenticatedData);
    let mut scratch = [0u8; 1024];
    let mut reader = AuthenticatedDataStreamReader::new(&mut scratch);
    let step = reader.step(&message, true).unwrap();
    assert_eq!(step.event, StreamEvent::Header);
    let header = reader.header().unwrap();
    assert_eq!(header.mac_algorithm.algorithm, ID_HMAC_WITH_SHA256);
    assert!(header.digest_algorithm.is_none());
    assert_eq!(header.content_type, oid::ID_DATA);
    let recipient = header.recipient_for_kek(b"kek-1").unwrap();
    let verifier =
        header.verifier_with(&recipient, &key_wrap(), &HMACInputVerifierProvider::new()).unwrap();
    assert!(matches!(reader.auth_attrs(), Err(CMSError::ASN1(_))));
    assert!(matches!(reader.finish(verifier), Err(CMSError::ASN1(_))));

    // A header longer than the scratch.
    let mut scratch = [0u8; 32];
    let mut reader = AuthenticatedDataStreamReader::new(&mut scratch);
    match reader.step(&message, true).unwrap_err() {
        CMSError::ASN1(e) => assert!(matches!(e.kind(), ErrorKind::InsufficientSize { .. })),
        other => panic!("{other:?}"),
    }
}

/// What follows the content is in the order of RFC 5652 Section 9.1, `authAttrs`, `mac`
/// and `unauthAttrs`, each once, for this reader as for the whole-message one; where the
/// two differ is in what this one does not decode.
#[test]
fn the_members_after_the_content_are_held_to_their_order() {
    let content = content(50);
    let refused = |message: &[u8]| {
        for feed in [1, 9, 4096] {
            let result = read(message, feed, None);
            assert!(matches!(result, Err(CMSError::ASN1(_))), "{result:?}");
        }
        let result = verify_whole(message, None);
        assert!(matches!(result, Err(CMSError::ASN1(_))), "{result:?}");
    };
    let attribute = seq(&[&common::oid(&[0x2a, 0x03]), &tlv(0x31, &[0x05, 0x00])]);
    let unauthenticated = tlv(0xa3, &attribute);
    let primitive = tlv(0x83, &attribute);
    for shape in [Shape::default(), with_attributes()] {
        // The members of AuthenticatedData in a DER message, by place.
        let (auth_attrs, mac) = match shape.attributes {
            Some(_) => (Some(5), 6),
            None => (None, 4),
        };
        let replace = |message: &[u8], place: usize, new: &dyn Fn(&[u8]) -> Vec<u8>| {
            ber_common::replace_member(message, &[1, 0, place], new)
        };
        let mut scratch = [0u8; 1024];
        let message = builder_for::<SHA256>(&mut scratch, &shape).finish(&content).unwrap();

        // Once, after the MAC.
        let after = replace(&message, mac, &|mac| [mac, &unauthenticated].concat());
        for feed in [1, 9, 4096] {
            assert_eq!(read(&after, feed, None).unwrap(), content);
        }
        assert_eq!(verify_whole(&after, None).unwrap(), content);
        // Twice, before the MAC, before the attributes, and primitive.
        refused(&replace(&message, mac, &|mac| [mac, &unauthenticated, &unauthenticated].concat()));
        refused(&replace(&message, mac, &|mac| [&unauthenticated, mac].concat()));
        refused(&replace(&message, mac, &|mac| [mac, &primitive].concat()));
        if let Some(auth_attrs) = auth_attrs {
            refused(&replace(&message, auth_attrs, &|attributes| {
                [&unauthenticated, attributes].concat()
            }));
            // The attributes twice.
            refused(&replace(&message, auth_attrs, &|attributes| {
                [attributes, attributes].concat()
            }));
        }
        // Nothing after the MAC but those attributes, and no second MAC.
        refused(&replace(&message, mac, &|mac| [mac, mac].concat()));
        refused(&replace(&message, mac, &|mac| [mac, &[0x05, 0x00]].concat()));
        refused(&replace(&message, mac, &|_| Vec::new()));

        // Unauthenticated attributes that are not attributes: passed over here, not
        // decoded, and refused by the reader of the whole message.
        let malformed = replace(&message, mac, &|mac| [mac, &tlv(0xa3, &[0x30])].concat());
        assert_eq!(read(&malformed, 9, None).unwrap(), content);
        assert!(matches!(verify_whole(&malformed, None), Err(CMSError::ASN1(_))));
        // A MAC in segments: read whole, and refused here.
        let in_segments = replace(&message, mac, &|mac| tlv(0x24, mac));
        assert_eq!(verify_whole(&in_segments, None).unwrap(), content);
        match read(&in_segments, 9, None).unwrap_err() {
            CMSError::ASN1(e) => assert_eq!(*e.kind(), ErrorKind::ConstructedNotAllowed),
            other => panic!("{other:?}"),
        }
    }
}

/// The MAC is not checked, nor the attributes shown, before the message has ended, though
/// all of both has been read.
#[test]
fn nothing_is_verified_before_the_end() {
    let content = content(100);
    for shape in [Shape::default(), with_attributes()] {
        let message = write::<SHA256>(&content, 40, &shape);
        // Indefinite lengths throughout: the last four octets end the content's [0] and
        // the ContentInfo.
        assert_eq!(message[message.len() - 6..], [0; 6]);
        let mut scratch = [0u8; 1024];
        let mut reader = AuthenticatedDataStreamReader::new(&mut scratch);
        let step = reader.step(&message, false).unwrap();
        assert_eq!(step.event, StreamEvent::Header);
        let mut at = step.consumed;
        let mut verifier = reader
            .verifier_for_kek_with(b"kek-1", &key_wrap(), &HMACInputVerifierProvider::new())
            .unwrap();
        let short = &message[..message.len() - 2];
        loop {
            let step = reader.step(&short[at..], false).unwrap();
            at += step.consumed;
            match step.event {
                StreamEvent::Content(piece) => reader.update(&mut verifier, piece),
                StreamEvent::NeedMore { .. } => break,
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(at, short.len());
        let truncated = |error: CMSError| match error {
            CMSError::ASN1(e) => assert_eq!(*e.kind(), ErrorKind::Truncated),
            other => panic!("{other:?}"),
        };
        truncated(reader.auth_attrs().unwrap_err());
        let step = reader.step(&message[at..], true).unwrap();
        assert_eq!(step.event, StreamEvent::End);
        assert_eq!(reader.auth_attrs().unwrap().is_some(), shape.attributes.is_some());
    }
    // And `finish` likewise, which takes the verifier.
    let message = write::<SHA256>(&content, 40, &Shape::default());
    let mut scratch = [0u8; 1024];
    let mut reader = AuthenticatedDataStreamReader::new(&mut scratch);
    let step = reader.step(&message, false).unwrap();
    let mut at = step.consumed;
    let mut verifier = reader
        .verifier_for_kek_with(b"kek-1", &key_wrap(), &HMACInputVerifierProvider::new())
        .unwrap();
    let short = &message[..message.len() - 2];
    loop {
        let step = reader.step(&short[at..], false).unwrap();
        at += step.consumed;
        match step.event {
            StreamEvent::Content(piece) => reader.update(&mut verifier, piece),
            StreamEvent::NeedMore { .. } => break,
            other => panic!("{other:?}"),
        }
    }
    match reader.finish(verifier).unwrap_err() {
        CMSError::ASN1(e) => assert_eq!(*e.kind(), ErrorKind::Truncated),
        other => panic!("{other:?}"),
    }
}

/// The content type is read as a value: its length may be in BER's long form.
#[test]
fn a_content_type_with_a_long_form_length_is_read() {
    let content = content(100);
    let message = write::<SHA256>(&content, 40, &with_attributes());
    assert_eq!(message[..4], [0x30, 0x80, 0x06, 0x0b]);
    let long_form = [&message[..3], &[0x81][..], &message[3..]].concat();
    assert_eq!(read(&long_form, 16, None).unwrap(), content);
}

/// The reader's own ways to the verifier, a scratch that grows, and the attributes once
/// the end is reached.
#[test]
fn a_reader_finds_the_recipient_and_shows_the_attributes() {
    let content = content(64);
    let mut rng = DefaultRNG::default();
    let password = Password::new(PASSWORD).unwrap();
    let other = Password::new("another password altogether").unwrap();
    let calculator = HMACOutputCalculator::<SHA256>::new(&mut rng).unwrap();
    let (mut parameters, mut scratch) = ([0u8; 64], Vec::new());
    let wrapper =
        PBKDF2_PWRI_KEK_AES256KeyWrapper::<SHA256>::new(&password, &[1; 16], 1000, &mut parameters)
            .unwrap();
    let mut builder = AuthenticatedDataBuilder::new_vec_backed(&mut scratch, calculator)
        .with_attributes(AuthenticatedAttributes::new());
    builder.add_kek_recipient(b"kek-1", &key_wrap(), &mut rng).unwrap();
    builder.add_password_recipient(&wrapper, &mut rng).unwrap();
    let mut out = vec![0u8; 1024];
    let (len, mut writer) = builder.start_stream_out(&mut out).unwrap();
    let mut message = out[..len].to_vec();
    let len = writer.update_out(&content, &mut out).unwrap();
    message.extend_from_slice(&out[..len]);
    let len = writer.finish_out(&mut out).unwrap();
    message.extend_from_slice(&out[..len]);

    let provider = HMACInputVerifierProvider::new();
    for way in 0..3 {
        let mut scratch = Vec::new();
        let mut reader = AuthenticatedDataStreamReader::new_vec_backed(&mut scratch);
        let step = reader.step(&message, true).unwrap();
        assert_eq!(step.event, StreamEvent::Header);
        let mut at = step.consumed;
        let named = RecipientIdentifier::SubjectKeyIdentifier(OctetString::new(b"kek-1"));
        assert_eq!(
            reader.verifier_for_with(&named, &key_wrap(), &provider).err(),
            Some(CMSError::NoRecipient)
        );
        assert_eq!(
            reader.verifier_for_kek_with(b"kek-2", &key_wrap(), &provider).err(),
            Some(CMSError::NoRecipient)
        );
        let header = reader.header().unwrap();
        let by_password = header.password_recipients().next().unwrap().unwrap();
        let refused = header.verifier(&by_password, &PBKDF2KeyUnwrapper::new(&other)).err();
        assert_eq!(
            refused,
            Some(CMSError::PKIX(PKIXError::Cipher(SymmetricCipherError::DecryptionFailed)))
        );
        let mut verifier = match way {
            0 => reader.verifier_for_kek_with(b"kek-1", &key_wrap(), &provider).unwrap(),
            1 => header.verifier(&by_password, &PBKDF2KeyUnwrapper::new(&password)).unwrap(),
            _ => {
                let recipient = header.recipient_for_kek(b"kek-1").unwrap();
                header.verifier_with(&recipient, &key_wrap(), &provider).unwrap()
            }
        };
        loop {
            let step = reader.step(&message[at..], true).unwrap();
            at += step.consumed;
            match step.event {
                StreamEvent::Content(piece) => reader.update(&mut verifier, piece),
                StreamEvent::End => break,
                other => panic!("{other:?}"),
            }
        }
        let attributes = reader.auth_attrs().unwrap().unwrap();
        assert_eq!(attributes.len(), 3);
        assert_eq!(attributes.content_type().unwrap(), oid::ID_DATA);
        reader.finish(verifier).unwrap();
    }
}

#[test]
fn a_stream_writer_refuses_what_the_builder_does() {
    let mut rng = DefaultRNG::default();
    // No recipient.
    let calculator = HMACOutputCalculator::<SHA256>::new(&mut rng).unwrap();
    let mut scratch = [0u8; 512];
    let builder = AuthenticatedDataBuilder::new(&mut scratch, calculator);
    let mut out = [0xAAu8; 512];
    constraint_violated(builder.start_stream_out(&mut out).map(|(len, _)| len));
    assert!(out.iter().all(|&b| b == 0));
    // An attribute the builder writes itself.
    let value = [0x02, 0x01, 0x07];
    let refused = [EncodedAttribute::new(oid::ID_MESSAGE_DIGEST, &value)];
    let attributes = AuthenticatedAttributes::new().with_authenticated(&refused);
    let shape = Shape { attributes: Some(attributes), ..Shape::default() };
    let mut scratch = [0u8; 512];
    let builder = builder_for::<SHA256>(&mut scratch, &shape);
    let result = builder.start_stream_out(&mut out).map(|(len, _)| len);
    assert_eq!(result.unwrap_err(), CMSError::RefusedAttribute);
    // Outputs too short: for the start, for a piece, for the end.
    let mut scratch = [0u8; 512];
    let builder = builder_for::<SHA256>(&mut scratch, &with_attributes());
    let mut short = [0xAAu8; 40];
    assert!(matches!(
        builder.start_stream_out(&mut short).map(|(len, _)| len),
        Err(CMSError::ASN1(_))
    ));
    assert_eq!(short, [0; 40]);
    let mut scratch = [0u8; 512];
    let builder = builder_for::<SHA256>(&mut scratch, &with_attributes());
    let (_, mut writer) = builder.start_stream_out(&mut out).unwrap();
    let mut short = [0u8; 20];
    assert!(matches!(writer.update_out(&[0u8; 16], &mut short), Err(CMSError::ASN1(_))));
    assert_eq!(writer.update_out(&[0u8; 14], &mut short), Ok(16));
    assert_eq!(writer.update_out(&[], &mut short), Ok(0));
    let mut short = [0xAAu8; 60];
    assert!(matches!(writer.finish_out(&mut short), Err(CMSError::ASN1(_))));
    assert_eq!(short, [0; 60]);
}

/// `StreamInput` drives the reader from a `Read`, whatever the capacity.
#[cfg(feature = "std")]
#[test]
fn the_message_is_read_from_a_source() {
    use bouncycastle_pkix::cms::StreamInput;
    let content = content(5000);
    for shape in [Shape::default(), with_attributes()] {
        let message = write::<SHA256>(&content, 700, &shape);
        for capacity in [1, 64, 8192] {
            let mut scratch = [0u8; 1024];
            let mut reader = AuthenticatedDataStreamReader::new(&mut scratch);
            let mut input = StreamInput::new(&message[..], capacity);
            input.read_header(&mut reader).unwrap();
            let mut verifier = reader.verifier_for_kek_with(
                b"kek-1",
                &key_wrap(),
                &HMACInputVerifierProvider::new(),
            );
            let verifier_ref = verifier.as_mut().unwrap();
            let mut read = Vec::new();
            while let Some(piece) = input.read_content(&mut reader).unwrap() {
                reader.update(verifier_ref, piece);
                read.extend_from_slice(piece);
            }
            assert_eq!(read, content);
            reader.finish(verifier.unwrap()).unwrap();
        }
    }
}

/// A MAC key of 48 or 64 octets goes to a password recipient under the AES key wrap
/// (RFC 3565 Section 2.5), which takes whole 64-bit blocks, in a stream as in one piece.
#[test]
fn the_longer_mac_keys_go_under_the_aes_key_wrap() {
    use bouncycastle_pkix::operator::pbe::PBKDF2_AESKeyWrapper;
    fn round_trip<H: MACHash>(key_len: usize) {
        let content = content(500);
        let mut rng = DefaultRNG::default();
        let password = Password::new(PASSWORD).unwrap();
        for attributes in [false, true] {
            let calculator = HMACOutputCalculator::<H>::new(&mut rng).unwrap();
            assert_eq!(HMACOutputCalculator::<H>::KEY_LEN, key_len);
            let (mut parameters, mut scratch) = ([0u8; 64], Vec::new());
            let wrapper =
                PBKDF2_AESKeyWrapper::<SHA256, 32>::new(&password, &[1; 16], 1000, &mut parameters)
                    .unwrap();
            let mut builder = AuthenticatedDataBuilder::new_vec_backed(&mut scratch, calculator);
            if attributes {
                builder = builder.with_attributes(AuthenticatedAttributes::new());
            }
            builder.add_password_recipient(&wrapper, &mut rng).unwrap();
            let mut out = vec![0u8; 1024];
            let (len, mut writer) = builder.start_stream_out(&mut out).unwrap();
            let mut message = out[..len].to_vec();
            for piece in content.chunks(128) {
                let len = writer.update_out(piece, &mut out).unwrap();
                message.extend_from_slice(&out[..len]);
            }
            let len = writer.finish_out(&mut out).unwrap();
            message.extend_from_slice(&out[..len]);

            let mut scratch = Vec::new();
            let mut reader = AuthenticatedDataStreamReader::new_vec_backed(&mut scratch);
            let step = reader.step(&message, true).unwrap();
            assert_eq!(step.event, StreamEvent::Header);
            let mut at = step.consumed;
            let header = reader.header().unwrap();
            let recipient = header.password_recipients().next().unwrap().unwrap();
            let mut verifier =
                header.verifier(&recipient, &PBKDF2KeyUnwrapper::new(&password)).unwrap();
            let mut read = Vec::new();
            loop {
                let step = reader.step(&message[at..], true).unwrap();
                at += step.consumed;
                match step.event {
                    StreamEvent::Content(piece) => {
                        reader.update(&mut verifier, piece);
                        read.extend_from_slice(piece);
                    }
                    StreamEvent::End => break,
                    other => panic!("{other:?}"),
                }
            }
            reader.finish(verifier).unwrap();
            assert_eq!(read, content);

            let mut scratch = Vec::new();
            let info = ContentInfo::from_ber_vec_backed(&message, &mut scratch).unwrap();
            let data = info.authenticated_data().unwrap();
            let recipient = data.password_recipients().next().unwrap().unwrap();
            let verified = data.verify(&recipient, &PBKDF2KeyUnwrapper::new(&password));
            assert_eq!(verified.unwrap(), content);
        }
    }
    round_trip::<SHA384>(48);
    round_trip::<SHA512>(64);
    round_trip::<SHA3_512>(64);
}

/// A calculator of the caller's: HMAC with SHA-256's, under the names it is given, which
/// counts what it is given to authenticate.
struct Naming<'c> {
    inner: HMACOutputCalculator<SHA256>,
    mac: AlgorithmIdentifier<'static>,
    digest: bouncycastle_pkix::asn1::OID<'static>,
    updates: &'c core::cell::Cell<usize>,
}

impl MACCalculator<'static> for Naming<'_> {
    fn algorithm_identifier(&self) -> AlgorithmIdentifier<'static> {
        self.mac.clone()
    }

    fn max_mac_len(&self) -> usize {
        self.inner.max_mac_len()
    }

    fn do_update(&mut self, data: &[u8]) {
        self.updates.set(self.updates.get() + 1);
        self.inner.do_update(data);
    }

    fn do_final_out(self, out: &mut [u8]) -> Result<usize, PKIXError> {
        self.inner.do_final_out(out)
    }
}

impl OutputMACCalculator<'static> for Naming<'_> {
    fn key(&self) -> &[u8] {
        self.inner.key()
    }

    fn digest_algorithm(&self) -> bouncycastle_pkix::asn1::OID<'static> {
        self.digest.clone()
    }
}

/// A builder writes nothing the default reader refuses for its algorithms, whatever a
/// caller's calculator names: no SHA-1 or SHAKE content digest and no HMAC with SHA-1,
/// whole or as a stream, and the calculator is given nothing first.
#[test]
fn a_builder_holds_a_callers_calculator_to_what_is_read() {
    use bouncycastle_pkix::operator::oid as operator_oid;
    let content = content(50);
    let updates = core::cell::Cell::new(0);
    // Each form of the builder under the names given: the whole message, and the stream
    // writer's start.
    let attempt = |mac: AlgorithmIdentifier<'static>,
                   digest: bouncycastle_pkix::asn1::OID<'static>,
                   attributes: bool|
     -> [Result<Vec<u8>, CMSError>; 2] {
        [false, true].map(|stream| {
            let mut rng = DefaultRNG::default();
            let calculator = Naming {
                inner: HMACOutputCalculator::<SHA256>::new(&mut rng).unwrap(),
                mac: mac.clone(),
                digest: digest.clone(),
                updates: &updates,
            };
            let mut scratch = [0u8; 512];
            let mut builder =
                AuthenticatedDataBuilder::<_, 1>::new_bounded(&mut scratch, calculator);
            if attributes {
                builder = builder.with_attributes(AuthenticatedAttributes::new());
            }
            builder.add_kek_recipient(b"kek-1", &key_wrap(), &mut rng).unwrap();
            let mut out = vec![0xAAu8; 1024];
            let len = if stream {
                builder.start_stream_out(&mut out).map(|(len, _)| len)
            } else {
                builder.finish_out(&content, &mut out)
            };
            if len.is_err() && !stream {
                assert!(out.iter().all(|&b| b == 0));
            }
            len.map(|len| out[..len].to_vec())
        })
    };
    let null = |id| AlgorithmIdentifier {
        algorithm: id,
        parameters: Some(AlgorithmParameters::Null(bouncycastle_pkix::asn1::Null)),
    };
    let hmac_sha256 = || null(ID_HMAC_WITH_SHA256);

    // What the library's own calculator names is written.
    let [whole, start] = attempt(hmac_sha256(), operator_oid::ID_SHA256, true);
    assert_eq!(verify_whole(&whole.unwrap(), None).unwrap(), content);
    start.unwrap();
    assert_eq!(updates.replace(0), 1);

    // The content digest of a message with attributes.
    let unknown = bouncycastle_pkix::asn1::oid!("1.2.3.4");
    let digests =
        [operator_oid::ID_SHA1, operator_oid::ID_SHAKE128, operator_oid::ID_SHAKE256, unknown];
    for digest in digests {
        for result in attempt(hmac_sha256(), digest.clone(), true) {
            assert_eq!(result.unwrap_err(), CMSError::DigestAlgorithmMismatch, "{digest:?}");
        }
        assert_eq!(updates.get(), 0);
        // Without attributes nothing is digested, and no digest is named.
        let [whole, start] = attempt(hmac_sha256(), digest, false);
        assert_eq!(verify_whole(&whole.unwrap(), None).unwrap(), content);
        start.unwrap();
        assert_eq!(updates.replace(0), 1);
    }

    // HMAC with SHA-1 under either name, with and without parameters and attributes.
    for id in [ID_HMAC_SHA1, ID_HMAC_WITH_SHA1] {
        for mac in [AlgorithmIdentifier::new(id.clone()), null(id.clone())] {
            for attributes in [false, true] {
                for digest in [operator_oid::ID_SHA256, operator_oid::ID_SHA1] {
                    for result in attempt(mac.clone(), digest, attributes) {
                        let refused = result.unwrap_err();
                        assert_eq!(refused, CMSError::PKIX(PKIXError::AlgorithmMismatch));
                    }
                }
            }
        }
    }
    assert_eq!(updates.get(), 0);
}

/// A provider of the caller's: the default one's verifiers, with its own answer on SHA-1
/// as a content digest.
struct Answering(bool);

impl InputMACVerifierProvider for Answering {
    type Verifier = HMACInputVerifier;

    fn get(
        &self,
        algorithm: &AlgorithmIdentifier<'_>,
        key: &[u8],
    ) -> Result<HMACInputVerifier, PKIXError> {
        HMACInputVerifierProvider::new().get(algorithm, key)
    }

    fn accepts_sha1_content_digest(&self, _mac_algorithm: &AlgorithmIdentifier<'_>) -> bool {
        self.0
    }
}

/// A message under HMAC with SHA-256 whose content digest is SHA-1: both readers ask the
/// provider whether that is taken, and give the same answer. `cms_authenticated_data_bc_java.rs`
/// has a provider that serves HMAC with SHA-1 and does not take SHA-1 with it.
#[test]
fn both_readers_ask_the_provider_about_a_sha1_content_digest() {
    use bouncycastle_core::symmetric_key::{FromAnyKeyMaterial, MACGenerationKey};
    use bouncycastle_core::traits::HashOneShot;
    use bouncycastle_digest::hmac::HMACKey;
    use bouncycastle_digest::sha1::SHA1;

    let content = content(50);
    let (digest_algorithm, auth_attrs, mac) = (3, 5, 6);
    let replace = |message: &[u8], place: usize, new: &dyn Fn(&[u8]) -> Vec<u8>| {
        ber_common::replace_member(message, &[1, 0, place], new)
    };
    let mut rng = DefaultRNG::default();
    let calculator = HMACOutputCalculator::<SHA256>::new(&mut rng).unwrap();
    let key = calculator.key().to_vec();
    let mut scratch = [0u8; 512];
    let mut builder = AuthenticatedDataBuilder::<_, 1>::new_bounded(&mut scratch, calculator)
        .with_attributes(AuthenticatedAttributes::new().without_algorithm_protection());
    builder.add_kek_recipient(b"kek-1", &key_wrap(), &mut rng).unwrap();
    let message = builder.finish(&content).unwrap();

    // The attributes with SHA-1's digest of `content`, in DER order, and their MAC.
    let made_over = |content: &[u8]| {
        let content_type = seq(&[
            &common::oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03]),
            &tlv(0x31, &common::oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01])),
        ]);
        let message_digest = seq(&[
            &common::oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04]),
            &tlv(0x31, &tlv(0x04, &SHA1::hash(content))),
        ]);
        let mut attributes = [content_type, message_digest];
        attributes.sort();
        let set = tlv(0x31, &attributes.concat());
        let material = KeyMaterial::<64>::from_bytes_as_type(&key, KeyType::MACKey).unwrap();
        let value = HMACKey::<SHA256>::from_key_material(&material).unwrap().mac(&set);
        let sha1 = common::oid(&[0x2b, 0x0e, 0x03, 0x02, 0x1a]);
        let altered = replace(&message, digest_algorithm, &|_| tlv(0xa1, &sha1));
        let altered = replace(&altered, auth_attrs, &|_| tlv(0xa2, &attributes.concat()));
        replace(&altered, mac, &|_| tlv(0x04, &value))
    };
    let whole = |message: &[u8], provider: &Answering| {
        let info = ContentInfo::from_ber(message, &mut [])?;
        let data = info.authenticated_data()?;
        let recipient = data.recipient_for_kek(b"kek-1")?;
        data.verify_with(&recipient, &key_wrap(), provider).map(<[u8]>::to_vec)
    };
    let stream = |message: &[u8], provider: &Answering| {
        let mut scratch = [0u8; 1024];
        let mut reader = AuthenticatedDataStreamReader::new(&mut scratch);
        let at = drive(&mut reader, message, 9, 0, true, |_, _| panic!("content first"))?;
        let mut verifier = reader.verifier_for_kek_with(b"kek-1", &key_wrap(), provider)?;
        let mut carried = Vec::new();
        drive(&mut reader, message, 9, at, false, |reader, piece| {
            reader.update(&mut verifier, piece);
            carried.extend_from_slice(piece);
        })?;
        reader.finish(verifier)?;
        Ok::<_, CMSError>(carried)
    };

    let under_sha1 = made_over(&content);
    // Taken where the provider says so, and the digest is then the content's.
    assert_eq!(whole(&under_sha1, &Answering(true)).unwrap(), content);
    assert_eq!(stream(&under_sha1, &Answering(true)).unwrap(), content);
    let of_other_content = made_over(b"other content");
    let mismatch = CMSError::MessageDigestMismatch;
    assert_eq!(whole(&of_other_content, &Answering(true)).unwrap_err(), mismatch);
    assert_eq!(stream(&of_other_content, &Answering(true)).unwrap_err(), mismatch);
    // Refused where it does not, by both as a digest that is not served.
    let refused = CMSError::DigestAlgorithmMismatch;
    assert_eq!(whole(&under_sha1, &Answering(false)).unwrap_err(), refused);
    assert_eq!(stream(&under_sha1, &Answering(false)).unwrap_err(), refused);
    assert_eq!(read(&under_sha1, 9, None).unwrap_err(), refused);
    assert_eq!(verify_whole(&under_sha1, None).unwrap_err(), refused);
}
