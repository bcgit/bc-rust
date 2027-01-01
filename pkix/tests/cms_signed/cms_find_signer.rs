//! A signer of a signed-data is found by its identifier, or by the certificate it names.
#![cfg(all(feature = "alloc", feature = "ecdsa"))]

use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::{ECDSAPrivateKey, ECDSAPublicKey};
use bouncycastle_pkix::asn1::{Int, OctetString};
use bouncycastle_pkix::cms::{ContentInfo, SignerIdentifier, sign_data};
use bouncycastle_pkix::operator::KeySigner;
use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
use bouncycastle_pkix::x509::{
    Certificate, CertificateBuilder, ExtensionsBuilder, NameBuilder, Time, Validity,
};
use bouncycastle_rng::DefaultRNG;

type Sk = ECDSAPrivateKey<P256, SHA256>;
type Pk = ECDSAPublicKey<P256, SHA256>;

const KEY_IDENTIFIER: [u8; 4] = [0xA1, 0xA2, 0xA3, 0xA4];

/// A self-signed certificate over `pk` with `serial`, and the subject key identifier if asked.
fn certificate(pk: &Pk, sk: &Sk, serial: u8, with_key_identifier: bool) -> Vec<u8> {
    let (mut name, mut spki, mut extensions) = ([0u8; 64], [0u8; Pk::SPKI_SCRATCH_LEN], [0u8; 64]);
    let serial = [serial];
    let mut builder = CertificateBuilder::self_signed(
        Int::new(&serial).unwrap(),
        NameBuilder::new(&mut name).with_common_name("Signer").finish().unwrap(),
        Validity::new(
            Time::new(2026, 12, 1, 0, 0, 0).unwrap(),
            Time::new(2027, 12, 1, 0, 0, 0).unwrap(),
        ),
        pk.to_spki(&mut spki).unwrap(),
    );
    if with_key_identifier {
        let extensions = ExtensionsBuilder::new(&mut extensions)
            .with_subject_key_identifier(&KEY_IDENTIFIER)
            .finish()
            .unwrap();
        builder = builder.with_extensions(extensions);
    }
    builder.sign(KeySigner::new(sk, &mut DefaultRNG::default()).unwrap()).unwrap()
}

#[test]
fn a_signer_is_found_by_its_identifier_and_by_its_certificate() {
    let mut rng = DefaultRNG::default();
    let (pk, sk): (Pk, Sk) = Sk::generate(&mut rng).unwrap();
    let (plain, keyed, other) = (
        certificate(&pk, &sk, 1, false),
        certificate(&pk, &sk, 2, true),
        certificate(&pk, &sk, 3, false),
    );
    let plain = Certificate::from_der(&plain).unwrap();
    let keyed = Certificate::from_der(&keyed).unwrap();
    let other = Certificate::from_der(&other).unwrap();

    // Named by issuer and serial number.
    let by_name = SignerIdentifier::from_certificate(&plain);
    let message =
        sign_data(b"content", &by_name, None, KeySigner::new(&sk, &mut rng).unwrap()).unwrap();
    let signed = ContentInfo::from_ber(&message, &mut []).unwrap().signed_data().unwrap();
    assert_eq!(signed.find_signer(&by_name).unwrap().unwrap().sid, by_name);
    assert_eq!(signed.find_signer_for(&plain).unwrap().unwrap().sid, by_name);
    assert!(signed.find_signer(&SignerIdentifier::from_certificate(&other)).unwrap().is_none());
    assert!(signed.find_signer_for(&other).unwrap().is_none());
    // The serial number is part of the name: the same issuer with another is another.
    assert!(signed.find_signer_for(&keyed).unwrap().is_none());

    // Named by the subject key identifier, which the certificate's extension gives.
    let by_key = SignerIdentifier::from_certificate_key_identifier(&keyed).unwrap().unwrap();
    assert_eq!(by_key, SignerIdentifier::SubjectKeyIdentifier(OctetString::new(&KEY_IDENTIFIER)));
    let message =
        sign_data(b"content", &by_key, None, KeySigner::new(&sk, &mut rng).unwrap()).unwrap();
    let signed = ContentInfo::from_ber(&message, &mut []).unwrap().signed_data().unwrap();
    assert_eq!(signed.find_signer(&by_key).unwrap().unwrap().sid, by_key);
    assert_eq!(signed.find_signer_for(&keyed).unwrap().unwrap().sid, by_key);
    assert!(signed.find_signer(&SignerIdentifier::from_certificate(&keyed)).unwrap().is_none());
    // A certificate with no such extension is not that signer's.
    assert!(signed.find_signer_for(&plain).unwrap().is_none());
    let another = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(&[0xA1]));
    assert!(signed.find_signer(&another).unwrap().is_none());
}
