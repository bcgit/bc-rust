//! The `Vec` forms of encoding: `asn1::encode_to_vec`, a certificate's and its signed
//! part's `encode`, and a `SubjectPublicKeyInfo` read from DER and written back.
#![cfg(all(feature = "alloc", feature = "ecdsa"))]

use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::{ECDSAPrivateKey, ECDSAPublicKey};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{Int, OctetString, encode_to_slice, encode_to_vec};
use bouncycastle_pkix::operator::KeySigner;
use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
use bouncycastle_pkix::x509::{
    Certificate, CertificateBuilder, NameBuilder, SubjectPublicKeyInfo, Time, Validity,
};
use bouncycastle_rng::DefaultRNG;

type Sk = ECDSAPrivateKey<P256, SHA256>;
type Pk = ECDSAPublicKey<P256, SHA256>;

#[test]
fn encode_to_vec_is_encode_to_slice_at_the_values_length() {
    for len in [0usize, 1, 127, 128, 300] {
        let octets = vec![0x5Au8; len];
        let value = OctetString::new(&octets);
        let mut out = vec![0u8; len + 8];
        let expected = encode_to_slice(&value, &mut out).unwrap();
        assert_eq!(encode_to_vec(&value).unwrap(), expected, "{len}");
    }
    assert_eq!(encode_to_vec(&Int::new(&[0x05]).unwrap()).unwrap(), [0x02, 0x01, 0x05]);
}

#[test]
fn a_certificate_and_its_parts_encode_to_what_they_were_read_from() {
    let mut rng = DefaultRNG::default();
    let (pk, sk): (Pk, Sk) = Sk::generate(&mut rng).unwrap();
    let (mut name, mut spki) = ([0u8; 64], [0u8; Pk::SPKI_SCRATCH_LEN]);
    let der = CertificateBuilder::self_signed(
        Int::new(&[0x01]).unwrap(),
        NameBuilder::new(&mut name).with_common_name("Encoded").finish().unwrap(),
        Validity::new(
            Time::new(2026, 12, 1, 0, 0, 0).unwrap(),
            Time::new(2027, 12, 1, 0, 0, 0).unwrap(),
        ),
        pk.to_spki(&mut spki).unwrap(),
    )
    .sign(KeySigner::new(&sk, &mut rng).unwrap())
    .unwrap();

    let certificate = Certificate::from_der(&der).unwrap();
    assert_eq!(certificate.encode().unwrap(), der);
    assert_eq!(certificate.tbs().encode().unwrap(), certificate.tbs_raw());

    // The certificate answers for its signed part.
    let tbs = certificate.tbs();
    assert_eq!(certificate.serial_number().as_bytes(), &[0x01]);
    assert_eq!(certificate.issuer(), &tbs.issuer);
    assert_eq!(certificate.subject(), &tbs.subject);
    assert_eq!(certificate.subject().to_string(), "CN=Encoded");
    assert_eq!(certificate.validity().not_before.fields(), (2026, 12, 1, 0, 0, 0));
    assert_eq!(certificate.validity().not_after.fields(), (2027, 12, 1, 0, 0, 0));
    assert_eq!(certificate.subject_public_key_info().public_key::<Pk>().unwrap(), pk);

    // The key as a file holds it: written, read back, and the same key.
    let info = &certificate.tbs().subject_public_key_info;
    let spki_der = info.encode().unwrap();
    assert_eq!(info.encoded_len().unwrap(), spki_der.len());
    let mut out = vec![0xA5u8; spki_der.len() + 4];
    assert_eq!(info.encode_out(&mut out).unwrap(), spki_der.len());
    assert_eq!(out[..spki_der.len()], spki_der);
    assert_eq!(out[spki_der.len()..], [0u8; 4]);
    assert!(info.encode_out(&mut out[..spki_der.len() - 1]).is_err());

    let read = SubjectPublicKeyInfo::from_der(&spki_der).unwrap();
    assert_eq!(read, *info);
    assert_eq!(read.public_key::<Pk>().unwrap(), pk);

    // Trailing octets, a truncated key, and BER's indefinite length are refused.
    let mut trailing = spki_der.clone();
    trailing.push(0);
    assert!(matches!(SubjectPublicKeyInfo::from_der(&trailing), Err(PKIXError::ASN1(_))));
    assert!(SubjectPublicKeyInfo::from_der(&spki_der[..spki_der.len() - 1]).is_err());
    let mut indefinite = vec![0x30, 0x80];
    indefinite.extend_from_slice(&spki_der[2..]);
    indefinite.extend_from_slice(&[0, 0]);
    assert!(SubjectPublicKeyInfo::from_der(&indefinite).is_err());
}
