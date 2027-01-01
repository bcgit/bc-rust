//! `CertificateBuilder::self_signed`.
#![cfg(feature = "ecdsa")]

/// `CertificateBuilder::self_signed` is `new` with the name in both places.
#[test]
fn self_signed_names_the_subject_as_issuer() {
    use bouncycastle_core::traits::{KeyPairGenerator, PublicKey};
    use bouncycastle_digest::sha2::SHA256;
    use bouncycastle_ec::P256;
    use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
    use bouncycastle_pkix::asn1::Int;
    use bouncycastle_pkix::operator::{DeterministicKeySigner, KeyVerifierProvider};
    use bouncycastle_pkix::x509::algorithms::ec_subject_public_key_info;
    use bouncycastle_pkix::x509::{Certificate, CertificateBuilder, Time, Validity};

    let mut rng = bouncycastle_rng::DefaultRNG::default();
    let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    let point = pk.encode();
    let mut scratch = [0u8; 64];
    let name = bouncycastle_pkix::x509::NameBuilder::new(&mut scratch)
        .with_common_name("Root")
        .finish()
        .unwrap();
    let validity = || Validity {
        not_before: Time::new(2026, 1, 1, 0, 0, 0).unwrap(),
        not_after: Time::new(2027, 1, 1, 0, 0, 0).unwrap(),
    };
    let spki = || ec_subject_public_key_info::<P256>(&point).unwrap();
    let serial = || Int::new(&[7]).unwrap();
    let (mut a, mut b) = ([0u8; 512], [0u8; 512]);
    let a_len = CertificateBuilder::self_signed(serial(), name.clone(), validity(), spki())
        .sign_out(DeterministicKeySigner::new(&sk).unwrap(), &mut a)
        .unwrap();
    let b_len = CertificateBuilder::new(serial(), name.clone(), validity(), name.clone(), spki())
        .sign_out(DeterministicKeySigner::new(&sk).unwrap(), &mut b)
        .unwrap();
    assert_eq!(a[..a_len], b[..b_len]);
    let certificate = Certificate::from_der(&a[..a_len]).unwrap();
    assert_eq!(certificate.tbs().issuer, name);
    assert_eq!(certificate.tbs().subject, name);
    certificate.verify_signature(&KeyVerifierProvider::new(&pk)).unwrap();
}
