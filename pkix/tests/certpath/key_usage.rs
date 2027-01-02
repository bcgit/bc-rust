//! The key usage that the RFC of a key's algorithm gives its certificate, in path validation: for
//! Ed25519, Ed448, X25519 and X448 keys (RFC 9295 Section 3), ML-KEM ones (RFC 9935 Section 5) and
//! HSS ones (RFC 9802 Section 6); and HashML-DSA keys, which "MUST NOT be in X.509 certificates
//! used for CRLs, OCSP, certificate issuance, and related PKIX protocols" (RFC 9881 Section 8.3).
#![cfg(all(feature = "alloc", feature = "ecdsa"))]

use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::{ECDSAPrivateKey, ECDSAPublicKey};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{BitString, Int, OID, oid as new_oid};
use bouncycastle_pkix::certpath::{
    CertPath, CertPathError, CertPathReason, CertPathValidator, PKIXParameters, TrustAnchor,
};
use bouncycastle_pkix::operator::{ContentSigner, KeySigner, MAX_DIGEST_LEN};
use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
use bouncycastle_pkix::x509::{
    AlgorithmIdentifier, Certificate, CertificateBuilder, Extension, ExtensionsBuilder, KeyUsage,
    NameBuilder, SubjectPublicKeyInfo, Time, Validity, oid,
};
use bouncycastle_rng::DefaultRNG;

type Key = ECDSAPrivateKey<P256, SHA256>;

fn year(year: u16) -> Time {
    Time::new(year, 1, 1, 0, 0, 0).unwrap()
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

/// A certificate that `signer` signs, with the DER of its basic constraints and the bits of its key
/// usage, where it is to have them.
fn issue(
    (issuer, signer): (&str, impl ContentSigner),
    (subject, key): (&str, SubjectPublicKeyInfo<'_>),
    basic_constraints: Option<&[u8]>,
    bits: Option<u16>,
) -> Vec<u8> {
    let (mut issuer_name, mut subject_name, mut extensions) = (Vec::new(), Vec::new(), Vec::new());
    let mut builder = ExtensionsBuilder::new_vec_backed(&mut extensions);
    if let Some(bits) = bits {
        builder = builder.with_key_usage(true, bits);
    }
    if let Some(der) = basic_constraints {
        builder = builder.with_extension(&Extension::new(oid::ID_CE_BASIC_CONSTRAINTS, true, der));
    }
    let certificate = CertificateBuilder::new(
        Int::new(&[1]).unwrap(),
        NameBuilder::new_vec_backed(&mut issuer_name).with_common_name(issuer).finish().unwrap(),
        Validity::new(year(2026), year(2036)),
        NameBuilder::new_vec_backed(&mut subject_name).with_common_name(subject).finish().unwrap(),
        key,
    );
    // With neither, the certificate has no extensions.
    match builder.finish() {
        Ok(extensions) => certificate.with_extensions(extensions),
        Err(_) => certificate,
    }
    .sign(signer)
    .unwrap()
}

/// A trust anchor with a P-256 key.
struct Root {
    pk: ECDSAPublicKey<P256, SHA256>,
    sk: Key,
}

impl Root {
    fn new() -> Self {
        let (pk, sk) = Key::generate(&mut DefaultRNG::default()).unwrap();
        Root { pk, sk }
    }

    /// A certificate for any octets as a key of `algorithm`: a target's key is not read.
    fn issue(
        &self,
        algorithm: &OID<'static>,
        basic_constraints: Option<&[u8]>,
        bits: Option<u16>,
    ) -> Vec<u8> {
        let spki = SubjectPublicKeyInfo {
            algorithm: AlgorithmIdentifier::new(algorithm.clone()),
            subject_public_key: BitString::new(0, &[0x5A; 32]).unwrap(),
        };
        self.issue_to(("Subject", spki), basic_constraints, bits)
    }

    fn issue_to(
        &self,
        subject: (&str, SubjectPublicKeyInfo<'_>),
        basic_constraints: Option<&[u8]>,
        bits: Option<u16>,
    ) -> Vec<u8> {
        let mut rng = DefaultRNG::default();
        let signer = KeySigner::new(&self.sk, &mut rng).unwrap();
        issue(("Root", signer), subject, basic_constraints, bits)
    }

    /// The root's own certificate.
    fn certificate(&self) -> Vec<u8> {
        let mut spki = Vec::new();
        let root = ("Root", self.pk.to_spki_vec_backed(&mut spki).unwrap());
        self.issue_to(root, Some(CA_TRUE), Some(KeyUsage::keyCertSign))
    }

    /// The reason that `path` is refused for under this root and the certificate that it is about,
    /// and nothing for a path that validates.
    fn refusal(&self, path: &[&[u8]]) -> Option<(CertPathReason, usize)> {
        refusal(&self.certificate(), path)
    }
}

/// An empty CRL of `issuer`'s.
#[cfg(feature = "eddsa")]
fn crl(issuer: &str, signer: impl ContentSigner) -> Vec<u8> {
    use bouncycastle_pkix::x509::CRLBuilder;

    let mut name = Vec::new();
    let name = NameBuilder::new_vec_backed(&mut name).with_common_name(issuer).finish().unwrap();
    CRLBuilder::new(name, year(2026)).with_next_update(year(2036)).sign(signer).unwrap()
}

/// The reasons these tests meet.
const REASONS: [CertPathReason; 3] = [
    CertPathReason::KeyUsageNotForKey,
    CertPathReason::InvalidKeyUsage,
    CertPathReason::AlgorithmConstrained,
];

fn refusal(root: &[u8], path: &[&[u8]]) -> Option<(CertPathReason, usize)> {
    let error = validate(root, path).err()?;
    let reason = REASONS.into_iter().find(|reason| reason == error.reason());
    Some((reason.unwrap_or_else(|| panic!("{error:?}")), error.index().unwrap()))
}

fn validate(root: &[u8], path: &[&[u8]]) -> Result<(), CertPathError> {
    let root = Certificate::from_der(root).unwrap();
    let anchors = [TrustAnchor::from_certificate(&root)];
    let params = PKIXParameters::new(&anchors, year(2030)).with_revocation_enabled(false);
    let path: Vec<_> = path.iter().map(|der| Certificate::from_der(der).unwrap()).collect();
    CertPathValidator::new().validate(&CertPath::new(&path), &params).map(|_| ())
}

/// Each of the nine bits by itself, and beside `one`, a key usage that is allowed by itself.
/// `allowed` is every one that it allows, all of them together among them.
fn the_nine_bits(
    algorithm: &OID<'static>,
    basic_constraints: Option<&[u8]>,
    one: u16,
    allowed: &[u16],
) {
    let root = Root::new();
    let sets = BITS.iter().flat_map(|&bit| [bit, bit | one]).chain(allowed.iter().copied());
    for bits in sets {
        let expected = (!allowed.contains(&bits)).then_some((CertPathReason::KeyUsageNotForKey, 0));
        let der = root.issue(algorithm, basic_constraints, Some(bits));
        assert_eq!(root.refusal(&[&der]), expected, "{algorithm} {basic_constraints:?} {bits:#x}");
    }
    // A certificate without the extension is not refused for it.
    let der = root.issue(algorithm, basic_constraints, None);
    assert_eq!(root.refusal(&[&der]), None, "{algorithm} {basic_constraints:?}");
}

/// RFC 9295 Section 3, of an end entity: at least one of nonRepudiation, digitalSignature and
/// cRLSign, which is a CRL issuer's that is no CA, and none of the others, keyCertSign among them;
/// but keyEncipherment is accepted beside one of the three, against the RFC.
#[test]
fn an_eddsa_key_of_an_end_entity() {
    let (signs, repudiation, crls) =
        (KeyUsage::digitalSignature, KeyUsage::nonRepudiation, KeyUsage::cRLSign);
    let allowed = [
        signs,
        repudiation,
        crls,
        signs | repudiation,
        signs | crls,
        repudiation | crls,
        signs | repudiation | crls,
    ];
    let wraps = KeyUsage::keyEncipherment;
    let allowed = [allowed, allowed.map(|bits| bits | wraps)].concat();
    let root = Root::new();
    for algorithm in [oid::ID_ED25519, oid::ID_ED448] {
        for basic_constraints in [None, Some(CA_FALSE)] {
            the_nine_bits(&algorithm, basic_constraints, signs, &allowed);
            // keyEncipherment makes no other bit allowed.
            for bit in BITS.into_iter().filter(|bit| !allowed.contains(&(bit | wraps))) {
                for bits in [wraps | bit, signs | wraps | bit] {
                    let der = root.issue(&algorithm, basic_constraints, Some(bits));
                    let expected = (!allowed.contains(&bits))
                        .then_some((CertPathReason::KeyUsageNotForKey, 0));
                    assert_eq!(root.refusal(&[&der]), expected, "{algorithm} {bits:#x}");
                }
            }
        }
    }
}

/// And of a certification authority: keyCertSign, and zero or more of those three.
#[test]
fn an_eddsa_key_of_a_ca() {
    let (issues, signs, repudiation, crls) = (
        KeyUsage::keyCertSign,
        KeyUsage::digitalSignature,
        KeyUsage::nonRepudiation,
        KeyUsage::cRLSign,
    );
    let allowed = [
        issues,
        issues | signs,
        issues | repudiation,
        issues | crls,
        issues | signs | repudiation | crls,
    ];
    for algorithm in [oid::ID_ED25519, oid::ID_ED448] {
        the_nine_bits(&algorithm, Some(CA_TRUE), issues, &allowed);
    }
}

/// The same section, of an X25519 or X448 key: keyAgreement, and one of encipherOnly and
/// decipherOnly or neither, whoever's the certificate is.
#[test]
fn an_x25519_or_x448_key() {
    let agrees = KeyUsage::keyAgreement;
    let allowed = [agrees, agrees | KeyUsage::encipherOnly, agrees | KeyUsage::decipherOnly];
    for algorithm in [oid::ID_X25519, oid::ID_X448] {
        for basic_constraints in [None, Some(CA_TRUE)] {
            the_nine_bits(&algorithm, basic_constraints, agrees, &allowed);
        }
        let root = Root::new();
        let both = agrees | KeyUsage::encipherOnly | KeyUsage::decipherOnly;
        let refused = Some((CertPathReason::KeyUsageNotForKey, 0));
        assert_eq!(root.refusal(&[&root.issue(&algorithm, None, Some(both))]), refused);
    }
}

/// RFC 9935 Section 5: keyEncipherment is the only key usage.
#[test]
fn an_ml_kem_key() {
    let wraps = KeyUsage::keyEncipherment;
    for algorithm in [oid::ID_ALG_ML_KEM_512, oid::ID_ALG_ML_KEM_768, oid::ID_ALG_ML_KEM_1024] {
        for basic_constraints in [None, Some(CA_TRUE)] {
            the_nine_bits(&algorithm, basic_constraints, wraps, &[wraps]);
        }
    }
}

/// RFC 9802 Section 6: an HSS key's are those for signatures, with keyCertSign for a CA alone. An
/// end entity's keyEncipherment is refused beside one of them too.
#[test]
fn an_hss_key() {
    let signs = [KeyUsage::digitalSignature, KeyUsage::nonRepudiation, KeyUsage::cRLSign];
    let (one, all) = (signs[0], signs[0] | signs[1] | signs[2]);
    let end_entity = [one, signs[1], signs[2], one | signs[1], one | signs[2], all];
    let issues = KeyUsage::keyCertSign;
    let ca = [&end_entity[..], &[issues, one | issues, all | issues]].concat();
    let algorithm = oid::ID_ALG_HSS_LMS_HASHSIG;
    for basic_constraints in [None, Some(CA_FALSE)] {
        the_nine_bits(&algorithm, basic_constraints, one, &end_entity);
    }
    the_nine_bits(&algorithm, Some(CA_TRUE), one, &ca);
}

/// RFC 9881 Section 8.3: a certificate with a HashML-DSA key is refused, with a key usage or
/// without. The identifiers on either side of the three are of SLH-DSA.
#[test]
fn a_hash_ml_dsa_key() {
    let root = Root::new();
    let signs = Some(KeyUsage::digitalSignature);
    for algorithm in [
        new_oid!("2.16.840.1.101.3.4.3.32"),
        new_oid!("2.16.840.1.101.3.4.3.33"),
        new_oid!("2.16.840.1.101.3.4.3.34"),
    ] {
        for bits in [None, signs] {
            let der = root.issue(&algorithm, None, bits);
            let refused = Some((CertPathReason::AlgorithmConstrained, 0));
            assert_eq!(root.refusal(&[&der]), refused, "{algorithm} {bits:?}");
        }
    }
    for algorithm in [new_oid!("2.16.840.1.101.3.4.3.31"), new_oid!("2.16.840.1.101.3.4.3.35")] {
        assert_eq!(root.refusal(&[&root.issue(&algorithm, None, signs)]), None, "{algorithm}");
    }
}

/// A signer that says it signs under `id-hash-ml-dsa-44-with-sha512`.
struct SaysHashMLDSA<S>(S);

impl<S: ContentSigner> ContentSigner for SaysHashMLDSA<S> {
    fn algorithm_identifier(&self) -> AlgorithmIdentifier<'static> {
        AlgorithmIdentifier::new(new_oid!("2.16.840.1.101.3.4.3.32"))
    }

    fn max_signature_value_len(&self) -> usize {
        self.0.max_signature_value_len()
    }

    fn do_update(&mut self, data: &[u8]) {
        self.0.do_update(data);
    }

    fn do_final_out(self, out: &mut [u8]) -> Result<usize, PKIXError> {
        self.0.do_final_out(out)
    }

    fn digest_algorithm_identifier(&self) -> Result<AlgorithmIdentifier<'static>, PKIXError> {
        self.0.digest_algorithm_identifier()
    }

    fn content_digest_out(
        &self,
        content: &[u8],
        out: &mut [u8; MAX_DIGEST_LEN],
    ) -> Result<usize, PKIXError> {
        self.0.content_digest_out(content, out)
    }
}

/// A certificate that is signed under a HashML-DSA identifier is refused for that.
#[test]
fn a_signature_under_hash_ml_dsa() {
    let (root, mut rng, mut spki) = (Root::new(), DefaultRNG::default(), Vec::new());
    let subject = ("Subject", root.pk.to_spki_vec_backed(&mut spki).unwrap());
    let signer = SaysHashMLDSA(KeySigner::new(&root.sk, &mut rng).unwrap());
    let der = issue(("Root", signer), subject, None, Some(KeyUsage::digitalSignature));
    assert_eq!(root.refusal(&[&der]), Some((CertPathReason::AlgorithmConstrained, 0)));
}

/// Basic constraints that do not decode make an EdDSA key's certificate neither a CA's nor an end
/// entity's.
#[test]
fn malformed_basic_constraints() {
    let root = Root::new();
    // A cA of 0x01, which DER does not have for TRUE.
    let malformed = Some(&[0x30, 0x03, 0x01, 0x01, 0x01][..]);
    let der = root.issue(&oid::ID_ED25519, malformed, Some(KeyUsage::cRLSign));
    let error = validate(&root.certificate(), &[&der]).unwrap_err();
    assert!(matches!(error.reason(), CertPathReason::Malformed(_)), "{error:?}");
    // Without a key usage there is nothing to ask them for.
    assert_eq!(root.refusal(&[&root.issue(&oid::ID_ED25519, malformed, None)]), None);
}

/// A CA that issued another certificate and has no keyCertSign is refused for that, as with any
/// key; the same certificate at the end of a path is refused for what its key asks for.
#[cfg(feature = "eddsa")]
#[test]
fn an_eddsa_key_of_an_issuer() {
    use bouncycastle_ec::ed25519::Ed25519PrivateKey;
    use bouncycastle_pkix::operator::OneShotKeySigner;

    let root = Root::new();
    let (pk, sk) = Ed25519PrivateKey::generate(&mut DefaultRNG::default()).unwrap();
    let mut spki = Vec::new();
    let spki = pk.to_spki_vec_backed(&mut spki).unwrap();
    let mut message = Vec::new();
    let signer = OneShotKeySigner::new_vec_backed(&sk, &mut message);
    let signs = Some(KeyUsage::digitalSignature);
    let ee = issue(("CA", signer), ("EE", spki.clone()), None, signs);
    for (bits, issuer, target) in [
        (KeyUsage::keyCertSign | KeyUsage::cRLSign, None, None),
        (
            KeyUsage::digitalSignature | KeyUsage::cRLSign,
            Some((CertPathReason::InvalidKeyUsage, 1)),
            Some((CertPathReason::KeyUsageNotForKey, 0)),
        ),
        (
            KeyUsage::keyCertSign | KeyUsage::digitalSignature | KeyUsage::keyEncipherment,
            Some((CertPathReason::KeyUsageNotForKey, 1)),
            Some((CertPathReason::KeyUsageNotForKey, 0)),
        ),
    ] {
        let ca = root.issue_to(("CA", spki.clone()), Some(CA_TRUE), Some(bits));
        assert_eq!(root.refusal(&[&ee, &ca]), issuer, "{bits:#x}");
        assert_eq!(root.refusal(&[&ca]), target, "{bits:#x}");
    }
    // One that is no CA, with a key usage that is a CA's.
    let ca = root.issue_to(("CA", spki.clone()), None, Some(KeyUsage::keyCertSign));
    assert_eq!(root.refusal(&[&ee, &ca]), Some((CertPathReason::KeyUsageNotForKey, 1)));
}

/// A CRL of a CA's that another key signs, which a second CA certifies under the first one's name.
/// The rules for that key are those for any other, and a certificate that breaks them leaves the
/// status of what the CRL covers undetermined.
#[cfg(feature = "eddsa")]
#[test]
fn an_eddsa_key_of_a_crl_signer() {
    use bouncycastle_ec::ed25519::Ed25519PrivateKey;
    use bouncycastle_pkix::operator::OneShotKeySigner;
    use bouncycastle_pkix::x509::CertificateList;

    let (root, ca, other) = (Root::new(), Root::new(), Root::new());
    let (pk, sk) = Ed25519PrivateKey::generate(&mut DefaultRNG::default()).unwrap();
    let (ec_pk, ec_sk) = Key::generate(&mut DefaultRNG::default()).unwrap();
    let mut scratches = [const { Vec::new() }; 5];
    let [root_spki, ca_spki, other_spki, spki, ec_spki] = &mut scratches;
    let ca_spki = ca.pk.to_spki_vec_backed(ca_spki).unwrap();
    let other_spki = other.pk.to_spki_vec_backed(other_spki).unwrap();
    let spki = pk.to_spki_vec_backed(spki).unwrap();
    let ec_spki = ec_pk.to_spki_vec_backed(ec_spki).unwrap();

    let mut rng = DefaultRNG::default();
    let (issues, crls) = (KeyUsage::keyCertSign, KeyUsage::cRLSign);
    let signs = Some(KeyUsage::digitalSignature);
    let root_spki = root.pk.to_spki_vec_backed(root_spki).unwrap();
    let root_der = root.issue_to(("Root", root_spki), Some(CA_TRUE), Some(issues | crls));
    let root_cert = Certificate::from_der(&root_der).unwrap();
    let ca_signer = KeySigner::new(&ca.sk, &mut rng).unwrap();
    let path = [
        issue(("CA", ca_signer), ("EE", ca_spki.clone()), None, signs),
        root.issue_to(("CA", ca_spki), Some(CA_TRUE), Some(issues)),
    ];
    let other_der = root.issue_to(("Other", other_spki), Some(CA_TRUE), Some(issues | crls));
    let of_root = crl("Root", KeySigner::new(&root.sk, &mut rng).unwrap());
    let of_other = crl("Other", KeySigner::new(&other.sk, &mut rng).unwrap());
    let by_ed25519 = crl("CA", OneShotKeySigner::new_vec_backed(&sk, &mut Vec::new()));
    let by_p256 = crl("CA", KeySigner::new(&ec_sk, &mut rng).unwrap());

    let mut validate = |signer: Option<(&SubjectPublicKeyInfo<'_>, Option<&[u8]>, u16)>,
                        by: &[u8]| {
        let signer = signer.map(|(key, basic_constraints, bits)| {
            let issuer = ("Other", KeySigner::new(&other.sk, &mut rng).unwrap());
            issue(issuer, ("CA", key.clone()), basic_constraints, Some(bits))
        });
        let pool: Vec<_> = signer.iter().chain([&other_der]).collect();
        let pool: Vec<_> = pool.iter().map(|der| Certificate::from_der(der).unwrap()).collect();
        let crls = [&of_root[..], &of_other, by].map(|der| CertificateList::from_der(der).unwrap());
        let path = path.each_ref().map(|der| Certificate::from_der(der).unwrap());
        let anchors = [TrustAnchor::from_certificate(&root_cert)];
        let params =
            PKIXParameters::new(&anchors, year(2030)).with_certificates(&pool).with_crls(&crls);
        match CertPathValidator::new().validate(&CertPath::new(&path), &params) {
            Ok(_) => true,
            Err(e) => {
                assert_eq!(*e.reason(), CertPathReason::UndeterminedRevocationStatus);
                assert_eq!(e.index(), Some(0));
                false
            }
        }
    };
    // The signer's certificate is what it takes.
    assert!(!validate(None, &by_ed25519));
    for (basic_constraints, bits, accepted) in [
        (None, crls, true),
        (Some(CA_FALSE), crls, true),
        (None, crls | KeyUsage::keyEncipherment, true),
        (Some(CA_TRUE), crls | issues, true),
        (Some(CA_TRUE), crls, false),
        (None, crls | issues, false),
    ] {
        let result = validate(Some((&spki, basic_constraints, bits)), &by_ed25519);
        assert_eq!(result, accepted, "{basic_constraints:?} {bits:#x}");
    }
    // A CA without keyCertSign is refused for its key's algorithm: with a P-256 key it signs CRLs.
    assert!(validate(Some((&ec_spki, Some(CA_TRUE), crls)), &by_p256));
}

/// Certificates that OpenSSL 3.5.10 made, each for its own kind of key under an Ed448 CA under an
/// Ed25519 root (`openssl genpkey`, and `openssl x509 -new -force_pubkey` with `-CA` and an
/// `-extfile` of `basicConstraints=critical,CA:..` and `keyUsage=critical,..`), validate:
///
/// | File | Key usage |
/// | --- | --- |
/// | `root`, `sub-ca` | keyCertSign and cRLSign, the second with digitalSignature |
/// | `ca` | keyCertSign |
/// | `ed25519`, `ed448` | digitalSignature, the second with nonRepudiation |
/// | `crl-issuer` | cRLSign, of an Ed25519 key that is no CA's |
/// | `x25519`, `x448` | keyAgreement, the second with encipherOnly |
/// | `ml-kem-512`, `-768`, `-1024` | keyEncipherment |
/// | `no-key-usage` | none, of an X25519 key |
///
/// `v3-req`, under `v3-req-root`, is of an Ed25519 key with the extensions of the `v3_req` section
/// of OpenSSL's example `openssl.cnf` (`openssl req -new -reqexts v3_req`, and `openssl x509 -req
/// -copy_extensions copy`): digitalSignature, nonRepudiation and keyEncipherment.
#[cfg(feature = "eddsa")]
#[test]
fn certificates_of_openssl() {
    let data = |name: &str| {
        let path = format!("{}/tests/key_usage_data/{name}.der", env!("CARGO_MANIFEST_DIR"));
        std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
    };
    let (root, ca) = (data("root"), data("ca"));
    for name in [
        "ed25519", "ed448", "crl-issuer", "sub-ca", "x25519", "x448", "ml-kem-512", "ml-kem-768",
        "ml-kem-1024", "no-key-usage",
    ] {
        assert_eq!(refusal(&root, &[&data(name), &ca]), None, "{name}");
    }
    assert_eq!(refusal(&data("v3-req-root"), &[&data("v3-req")]), None);
}
