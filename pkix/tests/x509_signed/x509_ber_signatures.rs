//! A certificate or CRL that arrives in BER verifies over its DER form, which is what its
//! signature is computed upon, and failing that over its encoding as it is.
#![cfg(all(feature = "alloc", feature = "ecdsa"))]

use bouncycastle_core::traits::{KeyPairGenerator, PublicKey};
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::{ECDSAPrivateKey, ECDSAPublicKey};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{Config, ErrorKind, Int, SequenceOf, UTF8String};
use bouncycastle_pkix::operator::{
    AcceptAsRead, ContentSigner, DeterministicKeySigner, KeySigner, KeyVerifierProvider,
};
use bouncycastle_pkix::x509::algorithms::ec_subject_public_key_info;
use bouncycastle_pkix::x509::oid::{
    ID_AT_COMMON_NAME, ID_AT_ORGANIZATION_NAME, ID_CE_BASIC_CONSTRAINTS,
};
use bouncycastle_pkix::x509::{
    AttributeTypeAndValue, CRLBuilder, Certificate, CertificateBuilder, CertificateList, Extension,
    Extensions, NameBuilder, RevokedCertificate, Time, Validity,
};
use bouncycastle_rng::DefaultRNG;

type Key = ECDSAPrivateKey<P256, SHA256>;
type PublicKeyOf = ECDSAPublicKey<P256, SHA256>;

/// One TLV of `der` and what follows it.
fn split(der: &[u8]) -> (&[u8], &[u8]) {
    let (header, len) = match der[1] {
        n if n < 0x80 => (2, usize::from(n)),
        0x81 => (3, usize::from(der[2])),
        0x82 => (4, usize::from(der[2]) << 8 | usize::from(der[3])),
        other => panic!("length octet {other:02x}"),
    };
    der.split_at(header + len)
}

/// `der`, one TLV, in BER that is not DER and reads into the same types: every constructed
/// value with an indefinite length, every primitive one with its length in the long form,
/// and a BOOLEAN that is true as `01`.
fn ber_of(der: &[u8]) -> Vec<u8> {
    let (tlv, rest) = split(der);
    assert!(rest.is_empty());
    let header = tlv.len() - split_len(tlv);
    let contents = &tlv[header..];
    let mut out = vec![tlv[0]];
    if tlv[0] & 0x20 != 0 {
        out.push(0x80);
        let mut members = contents;
        while !members.is_empty() {
            let (member, after) = split(members);
            out.extend(ber_of(member));
            members = after;
        }
        out.extend([0, 0]);
    } else {
        let len = u16::try_from(contents.len()).unwrap().to_be_bytes();
        out.extend([0x82, len[0], len[1]]);
        match (tlv[0], contents) {
            (0x01, [0xFF]) => out.push(0x01),
            _ => out.extend_from_slice(contents),
        }
    }
    out
}

fn split_len(tlv: &[u8]) -> usize {
    match tlv[1] {
        n if n < 0x80 => usize::from(n),
        0x81 => usize::from(tlv[2]),
        _ => usize::from(tlv[2]) << 8 | usize::from(tlv[3]),
    }
}

/// `der`, a certificate or a CRL, with its signed part as [`ber_of`] has it and the whole
/// under an indefinite length.
fn with_ber_tbs(der: &[u8]) -> Vec<u8> {
    let header = der.len() - split_len(der);
    let (tbs, rest) = split(&der[header..]);
    [&[0x30, 0x80][..], &ber_of(tbs), rest, &[0, 0]].concat()
}

fn certificate(sk: &Key, pk: &PublicKeyOf) -> Vec<u8> {
    let point = pk.encode();
    let mut scratch = [0u8; 64];
    let name = NameBuilder::new(&mut scratch).with_common_name("Root").finish().unwrap();
    let validity = Validity {
        not_before: Time::new(2026, 1, 1, 0, 0, 0).unwrap(),
        not_after: Time::new(2027, 1, 1, 0, 0, 0).unwrap(),
    };
    // BasicConstraints, critical, cA TRUE: two BOOLEANs that are true.
    let extensions =
        [Extension::new(ID_CE_BASIC_CONSTRAINTS, true, &[0x30, 0x03, 0x01, 0x01, 0xFF])];
    let mut extensions_scratch = [0u8; 64];
    let extensions = Extensions::from_slice(&extensions, &mut extensions_scratch).unwrap();
    let spki = ec_subject_public_key_info::<P256>(&point).unwrap();
    let mut out = [0u8; 512];
    let len = CertificateBuilder::self_signed(Int::new(&[7]).unwrap(), name, validity, spki)
        .with_extensions(extensions)
        .sign_out(DeterministicKeySigner::new(sk).unwrap(), &mut out)
        .unwrap();
    out[..len].to_vec()
}

#[test]
fn a_certificate_in_ber_verifies_over_its_der_form() {
    let mut rng = DefaultRNG::default();
    let (pk, sk) = Key::generate(&mut rng).unwrap();
    let (other, _) = Key::generate(&mut rng).unwrap();
    let der = certificate(&sk, &pk);
    let ber = with_ber_tbs(&der);
    assert!(Certificate::from_der(&ber).is_err());

    let read = Certificate::from_ber_with(&ber, &Config::BER).unwrap();
    assert_ne!(read.tbs_raw(), Certificate::from_der(&der).unwrap().tbs_raw());
    assert!(read.tbs().extensions.as_ref().unwrap().iter().next().unwrap().unwrap().critical);
    read.verify_signature(&KeyVerifierProvider::new(&pk)).unwrap();
    let wrong = read.verify_signature(&KeyVerifierProvider::new(&other));
    assert!(matches!(wrong, Err(PKIXError::Signature(_))));

    // A changed octet of the name is seen: "Root" is in the issuer and the subject.
    let at = ber.windows(4).position(|w| w == b"Root").unwrap();
    let mut changed = ber.clone();
    changed[at] = b'r';
    let read = Certificate::from_ber_with(&changed, &Config::BER).unwrap();
    let error = read.verify_signature(&KeyVerifierProvider::new(&pk));
    assert!(matches!(error, Err(PKIXError::Signature(_))));
}

/// A certificate in DER is verified over its bytes whatever its values hold: here a
/// PrintableString with a character outside its alphabet.
#[test]
fn a_der_certificate_with_a_value_out_of_its_type_verifies() {
    let mut rng = DefaultRNG::default();
    let (pk, sk) = Key::generate(&mut rng).unwrap();
    let der = certificate(&sk, &pk);
    let header = der.len() - split_len(&der);
    let (tbs, rest) = split(&der[header..]);
    let (algorithm, _) = split(rest);
    let mut tbs = tbs.to_vec();
    let mut names = 0;
    for at in 0..tbs.len() - 4 {
        if &tbs[at..at + 4] == b"Root" {
            tbs[at - 2] = 0x13;
            tbs[at + 2] = b'*';
            names += 1;
        }
    }
    assert_eq!(names, 2);

    let mut signer = DeterministicKeySigner::new(&sk).unwrap();
    signer.do_update(&tbs);
    let mut signature = [0u8; 80];
    let len = signer.do_final_out(&mut signature).unwrap();
    let value = [&[0x03, u8::try_from(len + 1).unwrap(), 0x00][..], &signature[..len]].concat();
    let contents = [&tbs[..], algorithm, &value].concat();
    let len = u16::try_from(contents.len()).unwrap().to_be_bytes();
    let der = [&[0x30, 0x82, len[0], len[1]][..], &contents].concat();

    let read = Certificate::from_der(&der).unwrap();
    read.verify_signature(&KeyVerifierProvider::new(&pk)).unwrap();
}

/// A signer that signed the BER it wrote is verified over that by a provider that accepts it.
#[test]
fn a_certificate_signed_as_it_is_encoded_verifies() {
    let mut rng = DefaultRNG::default();
    let (pk, sk) = Key::generate(&mut rng).unwrap();
    let der = certificate(&sk, &pk);
    let header = der.len() - split_len(&der);
    let (tbs, rest) = split(&der[header..]);
    let (algorithm, _) = split(rest);
    let tbs = ber_of(tbs);

    let mut signer = DeterministicKeySigner::new(&sk).unwrap();
    signer.do_update(&tbs);
    let mut signature = [0u8; 80];
    let len = signer.do_final_out(&mut signature).unwrap();
    let value = [&[0x03, u8::try_from(len + 1).unwrap(), 0x00][..], &signature[..len]].concat();
    let ber = [&[0x30, 0x80][..], &tbs, algorithm, &value, &[0, 0]].concat();

    let read = Certificate::from_ber_with(&ber, &Config::BER).unwrap();
    let refused = read.verify_signature(&KeyVerifierProvider::new(&pk));
    assert!(matches!(refused, Err(PKIXError::Signature(_))), "{refused:?}");
    read.verify_signature(&AcceptAsRead::new(KeyVerifierProvider::new(&pk))).unwrap();

    // With the signature in segments the certificate is read through a scratch, where
    // what was signed is kept as it was read.
    let (first, second) = signature[..len].split_at(8);
    let segment = |data: &[u8]| [&[0x03, data.len() as u8 + 1, 0x00][..], data].concat();
    let value = [&[0x23, 0x80][..], &segment(first), &segment(second), &[0, 0]].concat();
    let ber = [&[0x30, 0x80][..], &tbs, algorithm, &value, &[0, 0]].concat();
    let mut scratch = Vec::new();
    let read = Certificate::from_ber_vec_backed(&ber, &mut scratch).unwrap();
    assert_eq!(read.tbs_raw(), tbs);
    let refused = read.verify_signature(&KeyVerifierProvider::new(&pk));
    assert!(matches!(refused, Err(PKIXError::Signature(_))), "{refused:?}");
    read.verify_signature(&AcceptAsRead::new(KeyVerifierProvider::new(&pk))).unwrap();
}

#[test]
fn a_crl_in_ber_verifies_over_its_der_form() {
    let mut rng = DefaultRNG::default();
    let (pk, sk) = Key::generate(&mut rng).unwrap();
    let mut scratch = [0u8; 64];
    let issuer = NameBuilder::new(&mut scratch).with_common_name("Root").finish().unwrap();
    let issued = Time::new(2026, 12, 10, 13, 27, 4).unwrap();
    let revoked = [RevokedCertificate::new(Int::new(&[0x12, 0x34]).unwrap(), issued.clone())];
    let mut out = [0u8; 512];
    let len = CRLBuilder::new(issuer, issued)
        .with_revoked_certificates(SequenceOf::from_slice(&revoked))
        .sign_out(KeySigner::new(&sk, &mut rng).unwrap(), &mut out)
        .unwrap();
    let ber = with_ber_tbs(&out[..len]);
    assert!(CertificateList::from_der(&ber).is_err());
    let read = CertificateList::from_ber_with(&ber, &Config::BER).unwrap();
    read.verify_signature(&KeyVerifierProvider::new(&pk)).unwrap();

    let mut changed = ber.clone();
    let at = changed.windows(2).position(|w| w == [0x12, 0x34]).unwrap();
    changed[at] ^= 1;
    let read = CertificateList::from_ber_with(&changed, &Config::BER).unwrap();
    assert!(read.verify_signature(&KeyVerifierProvider::new(&pk)).is_err());
}

/// `der`, a certificate or a CRL, with its signature value, the BIT STRING it ends in, in
/// two segments, and the whole under an indefinite length.
fn with_segmented_signature(der: &[u8]) -> Vec<u8> {
    let header = der.len() - split_len(der);
    let (tbs, rest) = split(&der[header..]);
    let (algorithm, value) = split(rest);
    let bits = &value[value.len() - split_len(value)..];
    let (first, second) = bits[1..].split_at(10);
    let segment = |unused: u8, data: &[u8]| {
        [&[0x03, u8::try_from(data.len() + 1).unwrap(), unused][..], data].concat()
    };
    let value = [&[0x23, 0x80][..], &segment(0, first), &segment(0, second), &[0, 0]].concat();
    [&[0x30, 0x80][..], &ber_of(tbs), algorithm, &value, &[0, 0]].concat()
}

/// A certificate and a CRL with a string in segments are read through a scratch, and
/// verify.
#[test]
fn strings_in_segments_are_read_through_a_scratch() {
    let mut rng = DefaultRNG::default();
    let (pk, sk) = Key::generate(&mut rng).unwrap();
    let der = certificate(&sk, &pk);
    let ber = with_segmented_signature(&der);
    assert!(Certificate::from_ber_with(&ber, &Config::BER).is_err());
    assert!(Certificate::from_ber(&ber, &mut []).is_err());

    let mut scratch = vec![0u8; bouncycastle_pkix::asn1::definite_len(ber.len())];
    let read = Certificate::from_ber(&ber, &mut scratch).unwrap();
    read.verify_signature(&KeyVerifierProvider::new(&pk)).unwrap();
    assert_eq!(read.tbs().serial_number, Int::new(&[7]).unwrap());
    let mut scratch = Vec::new();
    let read = Certificate::from_ber_vec_backed(&ber, &mut scratch).unwrap();
    read.verify_signature(&KeyVerifierProvider::new(&pk)).unwrap();

    // DER, and BER with no string in segments, need no scratch.
    Certificate::from_ber(&der, &mut [])
        .unwrap()
        .verify_signature(&KeyVerifierProvider::new(&pk))
        .unwrap();
    let plain = with_ber_tbs(&der);
    Certificate::from_ber(&plain, &mut [])
        .unwrap()
        .verify_signature(&KeyVerifierProvider::new(&pk))
        .unwrap();

    let mut scratch = [0u8; 64];
    let issuer = NameBuilder::new(&mut scratch).with_common_name("Root").finish().unwrap();
    let issued = Time::new(2026, 12, 10, 13, 27, 4).unwrap();
    let mut out = [0u8; 512];
    let len = CRLBuilder::new(issuer, issued)
        .sign_out(KeySigner::new(&sk, &mut rng).unwrap(), &mut out)
        .unwrap();
    let ber = with_segmented_signature(&out[..len]);
    let mut scratch = Vec::new();
    let read = CertificateList::from_ber_vec_backed(&ber, &mut scratch).unwrap();
    read.verify_signature(&KeyVerifierProvider::new(&pk)).unwrap();
}

/// A name whose SET of two attributes is out of order in the encoding, signed over the DER
/// form, where they are in order; and the same signed as it is encoded.
#[test]
fn an_unsorted_name_verifies_either_way() {
    let mut rng = DefaultRNG::default();
    let (pk, sk) = Key::generate(&mut rng).unwrap();
    let point = pk.encode();
    let mut scratch = [0u8; 96];
    // One relative distinguished name of two attributes: CN "b" (2.5.4.3) and O "a"
    // (2.5.4.10), which DER has in that order.
    let attributes = [
        AttributeTypeAndValue::new(ID_AT_COMMON_NAME, UTF8String::new("b")),
        AttributeTypeAndValue::new(ID_AT_ORGANIZATION_NAME, UTF8String::new("a")),
    ];
    let name = NameBuilder::new(&mut scratch).with_rdns(&attributes).finish().unwrap();
    let validity = Validity {
        not_before: Time::new(2026, 1, 1, 0, 0, 0).unwrap(),
        not_after: Time::new(2027, 1, 1, 0, 0, 0).unwrap(),
    };
    let spki = ec_subject_public_key_info::<P256>(&point).unwrap();
    let mut out = [0u8; 512];
    let len = CertificateBuilder::self_signed(Int::new(&[7]).unwrap(), name, validity, spki)
        .sign_out(DeterministicKeySigner::new(&sk).unwrap(), &mut out)
        .unwrap();
    let der = &out[..len];

    // The two attributes, 12 octets each, change places in the issuer and the subject.
    let cn = [0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x01, b'b'];
    let o = [0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x0A, 0x0C, 0x01, b'a'];
    let sorted = [cn, o].concat();
    let unsorted = [o, cn].concat();
    let mut swapped = der.to_vec();
    let mut places = 0;
    for at in 0..swapped.len() - sorted.len() {
        if swapped[at..at + sorted.len()] == sorted[..] {
            swapped[at..at + sorted.len()].copy_from_slice(&unsorted);
            places += 1;
        }
    }
    assert_eq!(places, 2);
    // The signed part is held to the DER form by `from_der`.
    let strict = Certificate::from_der(&swapped).unwrap_err();
    assert!(matches!(&strict, PKIXError::ASN1(e) if e.kind() == &ErrorKind::SetOfNotSorted));
    let read = Certificate::from_ber(&swapped, &mut []).unwrap();
    read.verify_signature(&KeyVerifierProvider::new(&pk)).unwrap();

    // Signed as it is encoded, out of order.
    let header = swapped.len() - split_len(&swapped);
    let (tbs, rest) = split(&swapped[header..]);
    let (algorithm, _) = split(rest);
    let mut signer = DeterministicKeySigner::new(&sk).unwrap();
    signer.do_update(tbs);
    let mut signature = [0u8; 80];
    let len = signer.do_final_out(&mut signature).unwrap();
    let value = [&[0x03, u8::try_from(len + 1).unwrap(), 0x00][..], &signature[..len]].concat();
    let as_encoded = [&[0x30, 0x80][..], tbs, algorithm, &value, &[0, 0]].concat();
    let read = Certificate::from_ber(&as_encoded, &mut []).unwrap();
    let refused = read.verify_signature(&KeyVerifierProvider::new(&pk));
    assert!(matches!(refused, Err(PKIXError::Signature(_))), "{refused:?}");
    read.verify_signature(&AcceptAsRead::new(KeyVerifierProvider::new(&pk))).unwrap();
}
