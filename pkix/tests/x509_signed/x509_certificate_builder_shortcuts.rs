//! The shorter ways into a `CertificateBuilder`: a date for a time, a `u64` for a serial
//! number, a key for a `SubjectPublicKeyInfo`, and the issuer's certificate for its name.
#![cfg(all(feature = "alloc", feature = "ecdsa"))]

use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::{ECDSAPrivateKey, ECDSAPublicKey};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{Int, encode_to_slice};
use bouncycastle_pkix::operator::{KeySigner, KeyVerifierProvider};
use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
use bouncycastle_pkix::x509::{
    Certificate, CertificateBuilder, Name, NameBuilder, SubjectPublicKeyInfo, Time, Validity,
};
use bouncycastle_rng::DefaultRNG;

type Sk = ECDSAPrivateKey<P256, SHA256>;
type Pk = ECDSAPublicKey<P256, SHA256>;

fn validity() -> Validity {
    Validity::new(Time::from_date(2026, 12, 1).unwrap(), Time::from_date(2027, 12, 1).unwrap())
}

fn der_of(name: &Name<'_>) -> Vec<u8> {
    let mut out = [0u8; 256];
    let written = encode_to_slice(name, &mut out).unwrap().len();
    out[..written].to_vec()
}

#[test]
fn a_date_is_midnight_of_it_in_the_form_its_year_takes() {
    for year in [1949, 1950, 2026, 2049, 2050] {
        assert_eq!(Time::from_date(year, 2, 28).unwrap(), Time::new(year, 2, 28, 0, 0, 0).unwrap());
    }
    assert_eq!(Time::from_date(2028, 2, 29).unwrap().to_string(), "2028-02-29 00:00:00Z");
    for (year, month, day) in [(2027, 2, 29), (2026, 13, 1), (2026, 0, 1), (2026, 4, 31)] {
        assert!(matches!(Time::from_date(year, month, day), Err(PKIXError::InvalidForCreation(_))));
    }
}

#[test]
fn a_serial_number_given_as_a_u64_is_its_minimal_integer() {
    let mut rng = DefaultRNG::default();
    let (pk, sk): (Pk, Sk) = Sk::generate(&mut rng).unwrap();
    let cases: [(u64, &[u8]); 8] = [
        (1, &[0x01]),
        (0x7F, &[0x7F]),
        (0x80, &[0x00, 0x80]),
        (0xFF, &[0x00, 0xFF]),
        (0x0100, &[0x01, 0x00]),
        (0x7FFF_FFFF_FFFF_FFFF, &[0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]),
        (0x8000_0000_0000_0000, &[0x00, 0x80, 0, 0, 0, 0, 0, 0, 0]),
        (u64::MAX, &[0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]),
    ];
    for (serial, octets) in cases {
        let (mut name, mut spki) = (Vec::new(), Vec::new());
        let name =
            NameBuilder::new_vec_backed(&mut name).with_common_name("Serials").finish().unwrap();
        let spki = SubjectPublicKeyInfo::from_key_vec_backed(&pk, &mut spki).unwrap();
        let der = CertificateBuilder::self_signed(serial, name.clone(), validity(), spki.clone())
            .sign(KeySigner::new(&sk, &mut rng).unwrap())
            .unwrap();
        let certificate = Certificate::from_der(&der).unwrap();
        assert_eq!(certificate.tbs().serial_number.as_bytes(), octets, "{serial:#x}");
        certificate.verify_signature(&KeyVerifierProvider::new(&pk)).unwrap();

        // The same certificate as from the octets, less the signature's randomness.
        let from_int =
            CertificateBuilder::self_signed(Int::new(octets).unwrap(), name, validity(), spki)
                .sign(KeySigner::new(&sk, &mut rng).unwrap())
                .unwrap();
        let from_int = Certificate::from_der(&from_int).unwrap();
        assert_eq!(from_int.tbs_raw(), certificate.tbs_raw(), "{serial:#x}");
    }
}

/// RFC 5280 Section 4.1.2.2: "The serial number MUST be a positive integer".
#[test]
fn a_serial_number_of_zero_is_refused_at_signing() {
    let mut rng = DefaultRNG::default();
    let (pk, sk): (Pk, Sk) = Sk::generate(&mut rng).unwrap();
    let (mut name, mut spki) = (Vec::new(), Vec::new());
    let builder = CertificateBuilder::self_signed(
        0u64,
        NameBuilder::new_vec_backed(&mut name).with_common_name("Zero").finish().unwrap(),
        validity(),
        SubjectPublicKeyInfo::from_key_vec_backed(&pk, &mut spki).unwrap(),
    );
    assert!(matches!(
        builder.clone().sign(KeySigner::new(&sk, &mut rng).unwrap()),
        Err(PKIXError::InvalidForCreation(_))
    ));
    let mut out = [0xA5u8; 1024];
    assert!(matches!(
        builder.sign_out(KeySigner::new(&sk, &mut rng).unwrap(), &mut out),
        Err(PKIXError::InvalidForCreation(_))
    ));
    assert!(out.iter().all(|b| *b == 0));
}

#[test]
fn a_key_is_its_subject_public_key_info_through_either_constructor() {
    let mut rng = DefaultRNG::default();
    let (pk, _): (Pk, Sk) = Sk::generate(&mut rng).unwrap();
    let (mut a, mut b, mut c) =
        ([0u8; Pk::SPKI_SCRATCH_LEN], [0u8; Pk::SPKI_SCRATCH_LEN], Vec::new());
    let expected = pk.to_spki(&mut a).unwrap();
    assert_eq!(SubjectPublicKeyInfo::from_key(&pk, &mut b).unwrap(), expected);
    assert_eq!(SubjectPublicKeyInfo::from_key_vec_backed(&pk, &mut c).unwrap(), expected);
    assert_eq!(expected.public_key::<Pk>().unwrap(), pk);
    assert!(SubjectPublicKeyInfo::from_key(&pk, &mut [0u8; 8]).is_err());
}

#[test]
fn a_certificate_issued_by_another_has_that_ones_subject_as_its_issuer() {
    let mut rng = DefaultRNG::default();
    let (ca_pk, ca_sk): (Pk, Sk) = Sk::generate(&mut rng).unwrap();
    let (ee_pk, _): (Pk, Sk) = Sk::generate(&mut rng).unwrap();

    let (mut ca_name, mut ca_spki) = (Vec::new(), Vec::new());
    let ca_der = CertificateBuilder::self_signed(
        1u64,
        NameBuilder::new_vec_backed(&mut ca_name)
            .with_country("AU")
            .with_organization("Example")
            .with_common_name("Example CA")
            .finish()
            .unwrap(),
        validity(),
        SubjectPublicKeyInfo::from_key_vec_backed(&ca_pk, &mut ca_spki).unwrap(),
    )
    .sign(KeySigner::new(&ca_sk, &mut rng).unwrap())
    .unwrap();
    let ca = Certificate::from_der(&ca_der).unwrap();

    let (mut ee_name, mut ee_spki) = (Vec::new(), Vec::new());
    let ee_der = CertificateBuilder::issued_by(
        &ca,
        2u64,
        validity(),
        NameBuilder::new_vec_backed(&mut ee_name).with_common_name("leaf").finish().unwrap(),
        SubjectPublicKeyInfo::from_key_vec_backed(&ee_pk, &mut ee_spki).unwrap(),
    )
    .sign(KeySigner::new(&ca_sk, &mut rng).unwrap())
    .unwrap();
    let ee = Certificate::from_der(&ee_der).unwrap();

    assert_eq!(der_of(&ee.tbs().issuer), der_of(&ca.tbs().subject));
    assert_ne!(der_of(&ee.tbs().subject), der_of(&ee.tbs().issuer));
    assert_eq!(ee.tbs().serial_number.as_bytes(), [0x02]);
    assert_eq!(ee.public_key::<Pk>().unwrap(), ee_pk);
    ee.verify_signature(&KeyVerifierProvider::new(&ca_pk)).unwrap();

    // An issuer that is not self-issued gives its subject, not its own issuer, and the
    // certificate's accessors say which is which.
    let (mut below_name, mut below_spki) = (Vec::new(), Vec::new());
    let below_der = CertificateBuilder::issued_by(
        &ee,
        3u64,
        validity(),
        NameBuilder::new_vec_backed(&mut below_name).with_common_name("below").finish().unwrap(),
        SubjectPublicKeyInfo::from_key_vec_backed(&ee_pk, &mut below_spki).unwrap(),
    )
    .sign(KeySigner::new(&ca_sk, &mut rng).unwrap())
    .unwrap();
    let below = Certificate::from_der(&below_der).unwrap();
    assert_eq!(der_of(below.issuer()), der_of(ee.subject()));
    assert_ne!(der_of(below.issuer()), der_of(ee.issuer()));
    assert_eq!(below.subject().to_string(), "CN=below");
    assert_eq!(below.issuer().to_string(), "CN=leaf");
}
