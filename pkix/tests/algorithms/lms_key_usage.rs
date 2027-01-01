//! RFC 9802 Section 6, the key usage of a certificate with an HSS key, in path validation: every
//! bit, in certificates an ECDSA key issues, the library not signing with HSS.
#![cfg(all(feature = "alloc", feature = "ecdsa", feature = "lms"))]

use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::{ECDSAPrivateKey, ECDSAPublicKey};
use bouncycastle_pkix::asn1::Int;
use bouncycastle_pkix::certpath::{
    CertPath, CertPathError, CertPathReason, CertPathValidator, PKIXParameters, TrustAnchor,
};
use bouncycastle_pkix::operator::KeySigner;
use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
use bouncycastle_pkix::x509::{
    Certificate, CertificateBuilder, Extension, ExtensionsBuilder, KeyUsage, NameBuilder, Time,
    Validity, oid,
};
use bouncycastle_pqc::lms::HSSPublicKey;
use bouncycastle_rng::DefaultRNG;

fn year(year: u16) -> Time {
    Time::new(year, 1, 1, 0, 0, 0).unwrap()
}

/// The CA and the key it issues certificates with.
struct Issuer {
    pk: ECDSAPublicKey<P256, SHA256>,
    sk: ECDSAPrivateKey<P256, SHA256>,
}

impl Issuer {
    fn new() -> Self {
        let (pk, sk) = ECDSAPrivateKey::generate(&mut DefaultRNG::default()).unwrap();
        Issuer { pk, sk }
    }

    /// A certificate for `key` under `name`, with the DER of its basic constraints, if it is to
    /// have them, and the bits of its key usage.
    fn issue(
        &self,
        name: &str,
        key: &impl SubjectPublicKey,
        basic_constraints: Option<&[u8]>,
        bits: u16,
    ) -> Vec<u8> {
        let (mut issuer, mut subject) = (Vec::new(), Vec::new());
        let (mut spki, mut extensions) = (Vec::new(), Vec::new());
        let mut rng = DefaultRNG::default();
        let mut builder =
            ExtensionsBuilder::new_vec_backed(&mut extensions).with_key_usage(true, bits);
        if let Some(der) = basic_constraints {
            let extension = Extension::new(oid::ID_CE_BASIC_CONSTRAINTS, true, der);
            builder = builder.with_extension(&extension);
        }
        CertificateBuilder::new(
            Int::new(&[1]).unwrap(),
            NameBuilder::new_vec_backed(&mut issuer).with_common_name("CA").finish().unwrap(),
            Validity::new(year(2026), year(2036)),
            NameBuilder::new_vec_backed(&mut subject).with_common_name(name).finish().unwrap(),
            key.to_spki_vec_backed(&mut spki).unwrap(),
        )
        .with_extensions(builder.finish().unwrap())
        .sign(KeySigner::new(&self.sk, &mut rng).unwrap())
        .unwrap()
    }

    /// What path validation says of `der` under this CA.
    fn validate(&self, der: &[u8]) -> Result<(), CertPathError> {
        let ca = self.issue("CA", &self.pk, Some(CA_TRUE), KeyUsage::keyCertSign);
        let ca = Certificate::from_der(&ca).unwrap();
        let anchors = [TrustAnchor::from_certificate(&ca)];
        let params = PKIXParameters::new(&anchors, year(2027)).with_revocation_enabled(false);
        let path = [Certificate::from_der(der).unwrap()];
        CertPathValidator::new().validate(&CertPath::new(&path), &params).map(|_| ())
    }
}

/// The reason for a refusal, and none for a path that validates.
fn reason(result: &Result<(), CertPathError>) -> Option<&CertPathReason> {
    result.as_ref().err().map(CertPathError::reason)
}

/// `BasicConstraints` with cA TRUE, and with its default, FALSE.
const CA_TRUE: &[u8] = &[0x30, 0x03, 0x01, 0x01, 0xFF];
const CA_FALSE: &[u8] = &[0x30, 0x00];

/// The nine bits of RFC 5280 Section 4.2.1.3, in its order.
const BITS: [u16; 9] = [
    KeyUsage::digitalSignature,
    KeyUsage::nonRepudiation,
    KeyUsage::keyEncipherment,
    KeyUsage::dataEncipherment,
    KeyUsage::keyAgreement,
    KeyUsage::keyCertSign,
    KeyUsage::cRLSign,
    KeyUsage::encipherOnly,
    KeyUsage::decipherOnly,
];

/// Any HSS key: LMS_SHA256_M32_H5 with LMOTS_SHA256_N32_W8 in one level, its I and T\[1\]
/// whatever they may be.
fn hss_key() -> HSSPublicKey {
    let mut key = [0x5A; 60];
    key[..12].copy_from_slice(&[0, 0, 0, 1, 0, 0, 0, 5, 0, 0, 0, 4]);
    HSSPublicKey::from_bytes(&key).unwrap()
}

/// Each bit by itself and beside one that is allowed: a CA certificate has digitalSignature,
/// nonRepudiation, keyCertSign and cRLSign, one of an end entity the same less keyCertSign.
#[test]
fn the_nine_bits() {
    let (issuer, key) = (Issuer::new(), hss_key());
    for (basic_constraints, is_ca) in
        [(None, false), (Some(CA_FALSE), false), (Some(CA_TRUE), true)]
    {
        for bit in BITS {
            let allowed = match bit {
                KeyUsage::digitalSignature | KeyUsage::nonRepudiation | KeyUsage::cRLSign => true,
                KeyUsage::keyCertSign => is_ca,
                _ => false,
            };
            let expected = (!allowed).then_some(&CertPathReason::KeyUsageNotForKey);
            for bits in [bit, bit | KeyUsage::digitalSignature] {
                let der = issuer.issue("Subject", &key, basic_constraints, bits);
                assert_eq!(
                    reason(&issuer.validate(&der)),
                    expected,
                    "{basic_constraints:?} {bits:#06x}"
                );
            }
        }
    }
}

/// Basic constraints that do not decode do not make the certificate an end entity's.
#[test]
fn malformed_basic_constraints() {
    let (issuer, key) = (Issuer::new(), hss_key());
    // A cA of 0x01, which DER does not have for TRUE.
    let der =
        issuer.issue("Subject", &key, Some(&[0x30, 0x03, 0x01, 0x01, 0x01]), KeyUsage::cRLSign);
    assert!(matches!(reason(&issuer.validate(&der)), Some(CertPathReason::Malformed(_))));
}

/// The rule is of the certificate's own key, not of the one it is signed with: under the same
/// ECDSA key, an ECDSA key may be for key agreement and an HSS key not.
#[test]
fn the_rule_is_of_the_subject_key() {
    let (issuer, subject) = (Issuer::new(), Issuer::new());
    let agrees = KeyUsage::digitalSignature | KeyUsage::keyAgreement;
    let der = issuer.issue("Subject", &subject.pk, None, agrees);
    assert_eq!(reason(&issuer.validate(&der)), None);
    let der = issuer.issue("Subject", &hss_key(), None, agrees);
    let certificate = Certificate::from_der(&der).unwrap();
    assert_ne!(
        certificate.signature_algorithm.algorithm,
        certificate.subject_public_key_info().algorithm.algorithm
    );
    assert_eq!(reason(&issuer.validate(&der)), Some(&CertPathReason::KeyUsageNotForKey));
}
