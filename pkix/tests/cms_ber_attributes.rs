//! Signed attributes that a message has in an encoding that is not DER: the signature is
//! "over the complete DER encoding of the SignedAttrs value" (RFC 5652 Section 5.4), so it
//! is their DER form that is verified, and the encoding they have only for a provider that
//! accepts it.
#![cfg(all(feature = "alloc", feature = "ecdsa"))]

use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::{ECDSAPrivateKey, ECDSAPublicKey};
use bouncycastle_pkix::asn1::OctetString;
use bouncycastle_pkix::cms::{CMSError, ContentInfo, SignerIdentifier, oid, sign_data_out};
use bouncycastle_pkix::operator::{
    AcceptAsRead, ContentSigner, DeterministicKeySigner, KeySigner, KeyVerifierProvider,
};
use bouncycastle_rng::DefaultRNG;

const CONTENT: &[u8] = b"signed attributes in another encoding";

type Key = ECDSAPrivateKey<P256, SHA256>;

/// The length of the header of the DER value at the front of `der`, and of its contents.
fn der_lens(der: &[u8]) -> (usize, usize) {
    match der[1] {
        n if n < 0x80 => (2, usize::from(n)),
        0x81 => (3, usize::from(der[2])),
        0x82 => (4, usize::from(der[2]) << 8 | usize::from(der[3])),
        other => panic!("length octet {other:02x}"),
    }
}

/// `der`, one value, in BER that is not DER: every constructed value with an indefinite
/// length and every primitive one with its length in the long form, and the content, if
/// `segmented`, as an OCTET STRING in two segments.
fn ber_of(der: &[u8], segmented: bool) -> Vec<u8> {
    let (header, len) = der_lens(der);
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
        let (header, len) = der_lens(members);
        let (member, rest) = members.split_at(header + len);
        out.extend(ber_of(member, segmented));
        members = rest;
    }
    out.extend([0, 0]);
    out
}

/// Where the value at `at` in `ber`, as [`ber_of`] writes them, ends.
fn ber_end(ber: &[u8], at: usize) -> usize {
    if ber[at + 1] == 0x82 {
        return at + 4 + (usize::from(ber[at + 2]) << 8 | usize::from(ber[at + 3]));
    }
    assert_eq!(ber[at + 1], 0x80);
    let mut next = at + 2;
    while ber[next..next + 2] != [0, 0] {
        next = ber_end(ber, next);
    }
    next + 2
}

fn message(sk: &Key, rng: &mut DefaultRNG) -> Vec<u8> {
    let sid = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(&[0xAB; 20]));
    let mut out = vec![0u8; 1024];
    let len = sign_data_out(CONTENT, &sid, None, KeySigner::new(sk, rng).unwrap(), &mut out);
    out.truncate(len.unwrap());
    out
}

fn verify(
    message: &[u8],
    provider: &impl bouncycastle_pkix::operator::ContentVerifierProvider,
) -> Result<(), CMSError> {
    let mut scratch = Vec::new();
    let signed = ContentInfo::from_ber_vec_backed(message, &mut scratch)?.signed_data()?;
    let signer = signed.signers().next().unwrap()?;
    signer.verify::<SHA256, _>(&oid::ID_DATA, CONTENT, provider)
}

/// What a signer that kept to Section 5.4 signed is found whatever encoding the message
/// has the attributes in, read in place or through a scratch.
#[test]
fn attributes_in_ber_verify_over_their_der_form() {
    let mut rng = DefaultRNG::default();
    let (pk, sk) = Key::generate(&mut rng).unwrap();
    let (other, _) = Key::generate(&mut rng).unwrap();
    let der = message(&sk, &mut rng);
    verify(&der, &KeyVerifierProvider::new(&pk)).unwrap();

    for segmented in [false, true] {
        let ber = ber_of(&der, segmented);
        // In segments the content needs the scratch, and the attributes are not written
        // again in it.
        assert_eq!(ContentInfo::from_ber(&ber, &mut []).is_err(), segmented);
        let mut scratch = Vec::new();
        let signed =
            ContentInfo::from_ber_vec_backed(&ber, &mut scratch).unwrap().signed_data().unwrap();
        let signer = signed.signers().next().unwrap().unwrap();
        let attributes = signer.signed_attrs.as_ref().unwrap();
        assert!(!attributes.is_der_form());
        assert_eq!(attributes.contents()[..2], [0x30, 0x80]);
        assert_eq!(attributes.content_type().unwrap(), oid::ID_DATA);

        verify(&ber, &KeyVerifierProvider::new(&pk)).unwrap();
        verify(&ber, &AcceptAsRead::new(KeyVerifierProvider::new(&pk))).unwrap();
        let refused = verify(&ber, &KeyVerifierProvider::new(&other));
        assert!(matches!(refused, Err(CMSError::Signature(_))), "{refused:?}");
        let either = AcceptAsRead::new(KeyVerifierProvider::new(&other));
        assert!(matches!(verify(&ber, &either), Err(CMSError::Signature(_))));
    }

    // The two attributes in the other order, and nothing else changed.
    let info = ContentInfo::from_ber(&der, &mut []).unwrap();
    let signed = info.signed_data().unwrap();
    let signer = signed.signers().next().unwrap().unwrap();
    let attributes = signer.signed_attrs.as_ref().unwrap();
    assert!(attributes.is_der_form());
    let contents = attributes.contents();
    let (first_header, first_len) = der_lens(contents);
    let (first, second) = contents.split_at(first_header + first_len);
    let at = der.windows(contents.len()).position(|w| w == contents).unwrap();
    let mut swapped = der.clone();
    swapped[at..at + contents.len()].copy_from_slice(&[second, first].concat());
    let info = ContentInfo::from_ber(&swapped, &mut []).unwrap();
    let signed = info.signed_data().unwrap();
    let signer = signed.signers().next().unwrap().unwrap();
    let attributes = signer.signed_attrs.as_ref().unwrap();
    assert!(!attributes.is_der_form());
    let mut in_der = [0u8; 128];
    let len = attributes.der_for_signature(&mut in_der).unwrap();
    assert_eq!(in_der[2..len], *contents);
    let mut short = [0xAAu8; 16];
    assert!(matches!(attributes.der_for_signature(&mut short), Err(CMSError::ASN1(_))));
    assert_eq!(short, [0u8; 16]);
    verify(&swapped, &KeyVerifierProvider::new(&pk)).unwrap();
}

/// A signer that signed the attributes as it wrote them, under an indefinite length, is
/// refused unless the provider accepts that.
#[test]
fn attributes_signed_as_they_were_written_need_a_provider_that_accepts_it() {
    let mut rng = DefaultRNG::default();
    let (pk, sk): (ECDSAPublicKey<P256, SHA256>, _) = Key::generate(&mut rng).unwrap();
    let mut ber = ber_of(&message(&sk, &mut rng), false);
    // signedAttrs [0], which starts with the content-type attribute.
    let content_type = [0xA0, 0x80, 0x30, 0x80, 0x06, 0x82, 0x00, 0x09, 0x2A, 0x86, 0x48];
    let at = ber.windows(content_type.len()).position(|w| w == content_type).unwrap();
    let end = ber_end(&ber, at);
    let mut signer = DeterministicKeySigner::new(&sk).unwrap();
    signer.do_update(&[0x31]);
    signer.do_update(&ber[at + 1..end]);
    let mut value = [0u8; 80];
    let len = signer.do_final_out(&mut value).unwrap();
    // signatureAlgorithm follows, and then the signature.
    let signature = ber_end(&ber, end);
    let len_octets = u16::try_from(len).unwrap().to_be_bytes();
    let tlv = [&[0x04, 0x82, len_octets[0], len_octets[1]][..], &value[..len]].concat();
    ber.splice(signature..ber_end(&ber, signature), tlv);

    let plain = KeyVerifierProvider::new(&pk);
    let refused = verify(&ber, &plain);
    assert!(matches!(refused, Err(CMSError::Signature(_))), "{refused:?}");
    verify(&ber, &AcceptAsRead::new(KeyVerifierProvider::new(&pk))).unwrap();
    // Neither form is of a message with an attribute changed.
    let digest = [0x04, 0x82, 0x00, 0x20];
    let at = ber.windows(4).position(|w| w == digest).unwrap();
    ber[at + 4] ^= 1;
    let accepting = AcceptAsRead::new(KeyVerifierProvider::new(&pk));
    assert!(verify(&ber, &accepting).is_err());
}
