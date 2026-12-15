//! A CMS content read without the `ContentInfo` around it, as it is when it is the content
//! of another message.
#![cfg(all(feature = "std", feature = "aes", feature = "ecdsa"))]

use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
use bouncycastle_pkix::asn1::{ErrorKind, OctetString};
use bouncycastle_pkix::cms::{
    AuthEnvelopedData, AuthEnvelopedDataBuilder, CMSError, ContentInfo, EnvelopedData,
    EnvelopedDataBuilder, SignedData, SignerIdentifier, StreamOutput, oid, sign_data_out,
};
use bouncycastle_pkix::operator::aes::{
    AES_GCMOutputEncryptor, AESKeyWrap, AESMode, AESOutputEncryptor,
};
use bouncycastle_pkix::operator::{KeySigner, KeyVerifierProvider};
use bouncycastle_rng::DefaultRNG;

const CONTENT: &[u8] = b"content without a ContentInfo";

fn key_wrap() -> AESKeyWrap<16> {
    let kek = KeyMaterial::<16>::from_bytes_as_type(&[7; 16], KeyType::SymmetricCipherKey).unwrap();
    AESKeyWrap::from_key_material(&kek).unwrap()
}

/// What a `ContentInfo` in DER has as its content.
fn bare_of_der(der: &[u8]) -> &[u8] {
    let header = |der: &[u8]| match der[1] {
        n if n < 0x80 => 2,
        n => 2 + usize::from(n & 0x7f),
    };
    let after_sequence = &der[header(der)..];
    let after_type = &after_sequence[2 + usize::from(after_sequence[1])..];
    &after_type[header(after_type)..]
}

/// What a `ContentInfo` the stream writers wrote has as its content: the message is
/// `30 80`, the type, `a0 80`, the content and two ends of contents.
fn bare_of_stream(ber: &[u8]) -> &[u8] {
    assert_eq!(ber[..2], [0x30, 0x80]);
    let at = 2 + 2 + usize::from(ber[3]);
    assert_eq!(ber[at..at + 2], [0xa0, 0x80]);
    &ber[at + 2..ber.len() - 4]
}

fn short(e: CMSError) -> bool {
    matches!(e, CMSError::ASN1(e) if matches!(e.kind(), ErrorKind::InsufficientSize { .. }))
}

#[test]
fn signed_data() {
    let mut rng = DefaultRNG::default();
    let (_, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    let sid = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(&[0xAB; 20]));
    let mut message = vec![0u8; 1024];
    let signer = KeySigner::new(&sk, &mut rng).unwrap();
    let len = sign_data_out(CONTENT, &sid, None, signer, &mut message).unwrap();
    message.truncate(len);

    let within = ContentInfo::from_ber(&message, &mut []).unwrap().signed_data().unwrap();
    let bare = SignedData::from_ber(bare_of_der(&message), &mut []).unwrap();
    assert_eq!(format!("{bare:?}"), format!("{within:?}"));
    let mut scratch = Vec::new();
    let bare = SignedData::from_ber_vec_backed(bare_of_der(&message), &mut scratch).unwrap();
    assert_eq!(format!("{bare:?}"), format!("{within:?}"));

    // A ContentInfo is not one, nor is one with an octet after it.
    assert!(SignedData::from_ber(&message, &mut []).is_err());
    let longer = [bare_of_der(&message), &[0]].concat();
    assert!(SignedData::from_ber(&longer, &mut []).is_err());
}

/// `der`, one value, with every constructed value of indefinite length and every primitive
/// one with its length in the long form, and the content, if `segmented`, in two segments.
fn ber_of(der: &[u8], segmented: bool) -> Vec<u8> {
    let lens = |der: &[u8]| match der[1] {
        n if n < 0x80 => (2, usize::from(n)),
        0x81 => (3, usize::from(der[2])),
        0x82 => (4, usize::from(der[2]) << 8 | usize::from(der[3])),
        other => panic!("length octet {other:02x}"),
    };
    let (header, len) = lens(der);
    assert_eq!(der.len(), header + len);
    let contents = &der[header..];
    let long = |tag: u8, contents: &[u8]| {
        let len = u16::try_from(contents.len()).unwrap().to_be_bytes();
        [&[tag, 0x82, len[0], len[1]][..], contents].concat()
    };
    if der[0] & 0x20 == 0 {
        if segmented && der[0] == 0x04 && contents == CONTENT {
            let (a, b) = contents.split_at(5);
            return [&[0x24, 0x80][..], &long(0x04, a), &long(0x04, b), &[0, 0]].concat();
        }
        return long(der[0], contents);
    }
    let mut out = vec![der[0], 0x80];
    let mut members = contents;
    while !members.is_empty() {
        let (header, len) = lens(members);
        let (member, rest) = members.split_at(header + len);
        out.extend(ber_of(member, segmented));
        members = rest;
    }
    out.extend([0, 0]);
    out
}

/// In BER, a bare signed-data is read as one in a `ContentInfo` is: written again only for
/// a string in segments, with the signed attributes kept as they were read, which the
/// signature is verified over the DER form of.
#[test]
fn signed_data_in_ber() {
    let mut rng = DefaultRNG::default();
    let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    let sid = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(&[0xAB; 20]));
    let mut message = vec![0u8; 1024];
    let signer = KeySigner::new(&sk, &mut rng).unwrap();
    let len = sign_data_out(CONTENT, &sid, None, signer, &mut message).unwrap();
    message.truncate(len);
    for segmented in [false, true] {
        let ber = ber_of(&message, segmented);
        // 30 80, the type under a long length, a0 80, the content, two ends of contents.
        let at = 2 + 4 + 9;
        assert_eq!(ber[at..at + 2], [0xa0, 0x80]);
        let bare = &ber[at + 2..ber.len() - 4];
        assert_eq!(SignedData::from_ber(bare, &mut []).is_err(), segmented);
        let (mut a, mut b) = (Vec::new(), Vec::new());
        let within = ContentInfo::from_ber_vec_backed(&ber, &mut a).unwrap().signed_data().unwrap();
        let read = SignedData::from_ber_vec_backed(bare, &mut b).unwrap();
        assert_eq!(format!("{read:?}"), format!("{within:?}"));
        let signer = read.signers().next().unwrap().unwrap();
        let attributes = signer.signed_attrs.as_ref().unwrap();
        assert!(!attributes.is_der_form());
        assert_eq!(attributes.contents()[..2], [0x30, 0x80]);
        signer.verify::<SHA256, _>(&oid::ID_DATA, CONTENT, &KeyVerifierProvider::new(&pk)).unwrap();
    }
}

#[test]
fn enveloped_data() {
    let mut rng = DefaultRNG::default();
    let mut scratch = [0u8; 512];
    let encryptor = AESOutputEncryptor::<16>::new(AESMode::CBC, &mut rng).unwrap();
    let mut builder = EnvelopedDataBuilder::new(&mut scratch, encryptor);
    builder.add_kek_recipient(b"kek", &key_wrap(), &mut rng).unwrap();
    let message = builder.finish(CONTENT).unwrap();
    let bare = EnvelopedData::from_ber(bare_of_der(&message), &mut []).unwrap();
    let recipient = bare.recipients().next().unwrap().unwrap().into();
    assert_eq!(bare.decrypt(&recipient, &key_wrap()).unwrap(), CONTENT);
    assert!(EnvelopedData::from_ber(&message, &mut []).is_err());

    // One the stream writer wrote has its content in segments, and is read in the scratch.
    let mut scratch = [0u8; 512];
    let encryptor = AESOutputEncryptor::<16>::new(AESMode::CBC, &mut rng).unwrap();
    let mut builder = EnvelopedDataBuilder::new(&mut scratch, encryptor);
    builder.add_kek_recipient(b"kek", &key_wrap(), &mut rng).unwrap();
    let (mut key, mut output) = (None, StreamOutput::new(Vec::new()));
    let mut writer = builder.start_stream(&mut key, &mut output).unwrap();
    for part in CONTENT.chunks(7) {
        output.write_content(&mut writer, part).unwrap();
    }
    output.finish(writer).unwrap();
    let message = output.into_inner();
    let bare = bare_of_stream(&message);
    assert!(short(EnvelopedData::from_ber(bare, &mut []).unwrap_err()));
    let mut scratch = Vec::new();
    let read = EnvelopedData::from_ber_vec_backed(bare, &mut scratch).unwrap();
    let recipient = read.recipients().next().unwrap().unwrap().into();
    assert_eq!(read.decrypt(&recipient, &key_wrap()).unwrap(), CONTENT);
}

#[test]
fn authenticated_enveloped_data() {
    let mut rng = DefaultRNG::default();
    let mut scratch = [0u8; 512];
    let encryptor = AES_GCMOutputEncryptor::<16>::new(&mut rng).unwrap();
    let mut builder = AuthEnvelopedDataBuilder::new(&mut scratch, encryptor);
    builder.add_kek_recipient(b"kek", &key_wrap(), &mut rng).unwrap();
    let message = builder.finish(CONTENT).unwrap();
    let bare = AuthEnvelopedData::from_ber(bare_of_der(&message), &mut []).unwrap();
    let recipient = bare.recipients().next().unwrap().unwrap().into();
    assert_eq!(bare.decrypt(&recipient, &key_wrap()).unwrap(), CONTENT);
    assert!(AuthEnvelopedData::from_ber(&message, &mut []).is_err());

    // The stream writer's, with the content in segments and authenticated attributes.
    let mut scratch = [0u8; 512];
    let encryptor = AES_GCMOutputEncryptor::<16>::new(&mut rng).unwrap();
    let mut builder =
        AuthEnvelopedDataBuilder::new(&mut scratch, encryptor).with_content_type_attribute();
    builder.add_kek_recipient(b"kek", &key_wrap(), &mut rng).unwrap();
    let (mut key, mut output) = (None, StreamOutput::new(Vec::new()));
    let mut writer = builder.start_stream(&mut key, &mut output).unwrap();
    for part in CONTENT.chunks(7) {
        output.write_content(&mut writer, part).unwrap();
    }
    output.finish(writer).unwrap();
    let message = output.into_inner();
    let bare = bare_of_stream(&message);
    assert!(short(AuthEnvelopedData::from_ber(bare, &mut []).unwrap_err()));
    let mut scratch = Vec::new();
    let read = AuthEnvelopedData::from_ber_vec_backed(bare, &mut scratch).unwrap();
    assert!(read.auth_attrs.is_some());
    let recipient = read.recipients().next().unwrap().unwrap().into();
    assert_eq!(read.decrypt(&recipient, &key_wrap()).unwrap(), CONTENT);
}
