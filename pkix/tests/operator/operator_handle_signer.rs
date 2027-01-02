//! `HandleSigner`: a `ContentSigner` over a `PrivateKeyHandle`, under the key's own choice of
//! signature algorithm (`PrivateKeyHandle::signature_algorithm`) or the caller's. What it
//! signs, a certificate, a CRL and CMS signed-data, verifies with `AnyKeyVerifierProvider`
//! under the public key OpenSSL gave for the key (`pkcs8_data`, `eddsa_data`).
#![cfg(all(
    feature = "ecdsa",
    feature = "eddsa",
    feature = "mldsa",
    feature = "rsa",
    feature = "std"
))]

use super::scratch_common;

use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::traits::{KeyPairGenerator, PublicKey, RNG};
use bouncycastle_digest::sha1::SHA1;
use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512};
use bouncycastle_ec::ecdsa::ECDSA;
use bouncycastle_ec::ed448::Ed448;
use bouncycastle_ec::ed25519::Ed25519;
use bouncycastle_ec::{Bp256r1, Bp384r1, Bp512r1, P256, P384, P521, Secp256K1};
use bouncycastle_modexp::rsa::{Conventional, MGF1, RSA2048, RSASSA_PKCS1_v1_5, RSASSA_PSS};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{
    Config, ErrorKind, Int, OctetString, decode_from_slice, definite_len, encode_to_slice, oid,
};
use bouncycastle_pkix::cms::{
    CMSError, ContentInfo, SEGMENT_OVERHEAD, SignedDataStreamBuilder, SignedDataStreamWriter,
    SignerIdentifier, sign_data,
};
use bouncycastle_pkix::operator::{
    AnyKeyVerifierProvider, AnyPrivateKey, ContentSigner, Credential, CredentialStore,
    HandleSigner, MAX_DIGEST_LEN, PKIXSignatureAlgorithm, PrivateKeyHandle,
    default_signature_algorithm,
};
use bouncycastle_pkix::pkcs::PrivateKeyInfo;
use bouncycastle_pkix::x509::algorithms::ml_dsa_subject_public_key_info;
use bouncycastle_pkix::x509::{
    AlgorithmIdentifier, AlgorithmParameters, CRLBuilder, Certificate, CertificateBuilder,
    CertificateList, Name, NameBuilder, SubjectPublicKeyInfo, Time, Validity, oid as x509_oid,
};
use bouncycastle_pqc::mldsa::{
    MLDSA44, MLDSA44_SIG_LEN, MLDSA44PrivateKey, MLDSA65, MLDSA65_SIG_LEN, MLDSA65PrivateKey,
    MLDSA87, MLDSA87_SIG_LEN, MLDSA87PrivateKey,
};
use bouncycastle_rng::DefaultRNG;

const CONTENT: &[u8] = b"content signed through a key's handle";

fn data(dir: &str, name: &str) -> Vec<u8> {
    let path = format!("{}/tests/{dir}/{name}.der", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn id<A: PKIXSignatureAlgorithm<N>, const N: usize>() -> AlgorithmIdentifier<'static> {
    A::algorithm_identifier()
}

fn any_key(der: &[u8]) -> AnyPrivateKey {
    AnyPrivateKey::from_private_key_info(&PrivateKeyInfo::from_der(der).unwrap()).unwrap()
}

fn ml_dsa_spki<K, A, const PK_LEN: usize, const N: usize>(key_der: &[u8]) -> Vec<u8>
where
    K: KeyPairGenerator + bouncycastle_pkix::pkcs::algorithms::PKCS8PrivateKey,
    K::PublicKey: PublicKey<PK_LEN>,
    K::Error: core::fmt::Debug,
    A: bouncycastle_pkix::operator::algorithms::MLDSAParameterSet<N>,
{
    let typed: K = PrivateKeyInfo::from_der(key_der).unwrap().key().unwrap();
    let public = typed.pub_key().unwrap().encode();
    let spki = ml_dsa_subject_public_key_info::<A, N>(&public).unwrap();
    let mut der = vec![0u8; PK_LEN + 64];
    let len = encode_to_slice(&spki, &mut der).unwrap().len();
    der.truncate(len);
    der
}

fn validity() -> Validity {
    Validity::new(Time::new(2026, 1, 1, 0, 0, 0).unwrap(), Time::new(2036, 1, 1, 0, 0, 0).unwrap())
}

fn name<'s>(common_name: &str, scratch: &'s mut Vec<u8>) -> Name<'s> {
    NameBuilder::new_vec_backed(scratch).with_common_name(common_name).finish().unwrap()
}

/// A self-signed certificate of `spki`, signed by `key` under `algorithm` through a
/// `HandleSigner` over a `Vec`.
fn self_signed(
    key: &dyn PrivateKeyHandle,
    algorithm: &AlgorithmIdentifier<'_>,
    spki: &SubjectPublicKeyInfo<'_>,
) -> Vec<u8> {
    let (mut rng, mut gathered, mut n) = (DefaultRNG::default(), Vec::new(), Vec::new());
    let signer = HandleSigner::new_vec_backed(key, algorithm, &mut rng, &mut gathered).unwrap();
    let subject = name("signed through a handle", &mut n);
    CertificateBuilder::self_signed(Int::new(&[1]).unwrap(), subject, validity(), spki.clone())
        .sign(signer)
        .unwrap()
}

/// The key in `key_der` names `expected` as its signature algorithm, and under it, through
/// a `HandleSigner`, issues a certificate and a CRL and signs CMS signed-data, written in
/// one buffer and as a stream, each of which verifies under `spki_der`.
fn signs_everything(key_der: &[u8], spki_der: &[u8], expected: &AlgorithmIdentifier<'static>) {
    let key = any_key(key_der);
    let key: &dyn PrivateKeyHandle = &key;
    let spki = decode_from_slice::<SubjectPublicKeyInfo<'_>>(spki_der, &Config::DER).unwrap();
    let provider = AnyKeyVerifierProvider::from_spki(&spki).unwrap();
    let algorithm = key.signature_algorithm().unwrap();
    assert_eq!(algorithm, *expected);
    assert_eq!(default_signature_algorithm(&spki.algorithm).unwrap(), *expected);
    let mut rng = DefaultRNG::default();

    // The signer says what it was made with: the algorithm, and the key's longest value.
    let mut scratch = [0u8; 1024];
    let signer = HandleSigner::new(key, &algorithm, &mut rng, &mut scratch).unwrap();
    assert_eq!(signer.algorithm_identifier(), algorithm);
    assert_eq!(signer.max_signature_value_len(), key.max_signature_len());

    // A certificate, and the value in it is the form the algorithm's binding reads.
    let der = self_signed(key, &algorithm, &spki);
    let certificate = Certificate::from_der(&der).unwrap();
    assert_eq!(certificate.signature_algorithm, algorithm);
    certificate.verify_signature(&provider).unwrap();

    // A CRL, what is signed gathered in a slice.
    let (mut n, mut out) = (Vec::new(), vec![0u8; 16384]);
    let signer = HandleSigner::new(key, &algorithm, &mut rng, &mut scratch).unwrap();
    let len = CRLBuilder::new(name("handle CA", &mut n), Time::new(2026, 12, 14, 0, 0, 0).unwrap())
        .sign_out(signer, &mut out)
        .unwrap();
    let crl = CertificateList::from_der(&out[..len]).unwrap();
    assert_eq!(crl.signature_algorithm, algorithm);
    crl.verify_signature(&provider).unwrap();

    // CMS signed-data in one buffer: the digest is the signer's own.
    let sid = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(&[0xAB; 20]));
    let mut gathered = Vec::new();
    let signer = HandleSigner::new_vec_backed(key, &algorithm, &mut rng, &mut gathered).unwrap();
    let digest_algorithm = signer.digest_algorithm_identifier().unwrap();
    let message = sign_data(CONTENT, &sid, None, signer).unwrap();
    let info = ContentInfo::from_ber(&message, &mut []).unwrap();
    let signed = info.signed_data().unwrap();
    let signer_info = signed.signers().next().unwrap().unwrap();
    assert_eq!(signer_info.digest_algorithm, digest_algorithm);
    assert_eq!(signer_info.signature_algorithm, algorithm);
    signed.verify_signer(&signer_info, &provider).unwrap();

    // And as a stream, the content's digest computed by the signer.
    let mut gathered = Vec::new();
    let signer = HandleSigner::new_vec_backed(key, &algorithm, &mut rng, &mut gathered).unwrap();
    let mut builder = SignedDataStreamBuilder::<2>::new_bounded();
    builder.add_signer(&sid, &signer).unwrap();
    let mut message = Vec::new();
    let mut out = vec![0u8; 16384 + SEGMENT_OVERHEAD];
    let (len, mut writer) = builder.start_stream_out(&mut out).unwrap();
    message.extend_from_slice(&out[..len]);
    let len = writer.update_out(CONTENT, &mut out).unwrap();
    message.extend_from_slice(&out[..len]);
    let mut digest = [0u8; MAX_DIGEST_LEN];
    let digest_len = signer.content_digest_out(CONTENT, &mut digest).unwrap();
    let len = writer.signer_out(&sid, signer, &digest[..digest_len], &mut out).unwrap();
    message.extend_from_slice(&out[..len]);
    let len = writer.finish_out(&mut out[..SignedDataStreamWriter::FINISH_LEN]).unwrap();
    message.extend_from_slice(&out[..len]);
    let mut read = vec![0u8; definite_len(message.len())];
    let info = ContentInfo::from_ber(&message, &mut read).unwrap();
    let signed = info.signed_data().unwrap();
    assert_eq!(signed.content(), Some(CONTENT));
    let signer_info = signed.signers().next().unwrap().unwrap();
    assert_eq!(signer_info.digest_algorithm, digest_algorithm);
    signed.verify_signer(&signer_info, &provider).unwrap();
}

/// RSASSA-PSS with SHA-256, MGF1 over SHA-256 and a salt of 32 octets, as RFC 4055 Section
/// 3.1 encodes it: the trailer field left out.
const PSS_SHA256: [u8; 67] = [
    0x30, 0x41, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A, 0x30, 0x34, 0xA0,
    0x0F, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00,
    0xA1, 0x1C, 0x30, 0x1A, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x08, 0x30,
    0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0xA2, 0x03,
    0x02, 0x01, 0x20,
];

#[test]
fn ec_keys_default_to_ecdsa_with_the_hash_of_the_curves_size() {
    let cases = [
        ("ec-p256", id::<ECDSA<P256, SHA256>, 64>()),
        ("ec-secp256k1", id::<ECDSA<Secp256K1, SHA256>, 64>()),
        ("ec-bp256r1", id::<ECDSA<Bp256r1, SHA256>, 64>()),
        ("ec-p384", id::<ECDSA<P384, SHA384>, 96>()),
        ("ec-bp384r1", id::<ECDSA<Bp384r1, SHA384>, 96>()),
        ("ec-p521", id::<ECDSA<P521, SHA512>, 132>()),
        ("ec-bp512r1", id::<ECDSA<Bp512r1, SHA512>, 128>()),
    ];
    for (name, expected) in &cases {
        let spki = data("pkcs8_data", &format!("{name}-pub"));
        signs_everything(&data("pkcs8_data", name), &spki, expected);
    }
    assert_eq!(cases[0].1.algorithm, x509_oid::ECDSA_WITH_SHA256);
    assert_eq!(cases[3].1.algorithm, x509_oid::ECDSA_WITH_SHA384);
    assert_eq!(cases[5].1.algorithm, x509_oid::ECDSA_WITH_SHA512);
}

#[test]
fn edwards_curve_and_ml_dsa_keys_default_to_their_own_algorithm() {
    for (name, expected) in [("ed25519", id::<Ed25519, 64>()), ("ed448", id::<Ed448, 114>())] {
        let spki = data("eddsa_data", &format!("{name}-pub"));
        signs_everything(&data("eddsa_data", name), &spki, &expected);
    }
    let key = data("pkcs8_data", "ml-dsa-44-seed");
    let spki = ml_dsa_spki::<MLDSA44PrivateKey, MLDSA44, 1312, MLDSA44_SIG_LEN>(&key);
    signs_everything(&key, &spki, &id::<MLDSA44, MLDSA44_SIG_LEN>());
    let key = data("pkcs8_data", "ml-dsa-65-seed");
    let spki = ml_dsa_spki::<MLDSA65PrivateKey, MLDSA65, 1952, MLDSA65_SIG_LEN>(&key);
    signs_everything(&key, &spki, &id::<MLDSA65, MLDSA65_SIG_LEN>());
    let key = data("pkcs8_data", "ml-dsa-87-seed");
    let spki = ml_dsa_spki::<MLDSA87PrivateKey, MLDSA87, 2592, MLDSA87_SIG_LEN>(&key);
    signs_everything(&key, &spki, &id::<MLDSA87, MLDSA87_SIG_LEN>());
}

#[test]
fn rsa_keys_default_to_rsassa_pss_with_sha256() {
    let expected = decode_from_slice::<AlgorithmIdentifier<'_>>(&PSS_SHA256, &Config::DER).unwrap();
    for name in ["rsa-2048", "rsa-3072", "rsa-4096"] {
        let key = data("pkcs8_data", name);
        let algorithm = any_key(&key).signature_algorithm().unwrap();
        let mut der = [0u8; 80];
        assert_eq!(encode_to_slice(&algorithm, &mut der).unwrap(), PSS_SHA256);
        let spki = data("pkcs8_data", &format!("{name}-pub"));
        signs_everything(&key, &spki, &algorithm);
        assert_eq!(algorithm, expected);
    }
}

/// OpenSSL accepts a certificate signed under an RSA key's default as its own issuer, and
/// reads the parameters as they were meant; skipped if it is not installed.
#[test]
fn openssl_verifies_a_certificate_under_the_rsa_default() {
    let key = any_key(&data("pkcs8_data", "rsa-2048"));
    let spki_der = data("pkcs8_data", "rsa-2048-pub");
    let spki = decode_from_slice::<SubjectPublicKeyInfo<'_>>(&spki_der, &Config::DER).unwrap();
    let der = self_signed(&key, &key.signature_algorithm().unwrap(), &spki);
    if Command::new("openssl").arg("version").output().is_err() {
        eprintln!("openssl not found; skipping the cross-check");
        return;
    }
    let dir = scratch_common::ScratchDir::new("bc-handle-signer");
    let (der_path, pem_path) = (dir.join("self.der"), dir.join("self.pem"));
    std::fs::write(&der_path, &der).unwrap();
    let text = Command::new("openssl")
        .args(["x509", "-inform", "DER", "-text", "-in"])
        .arg(&der_path)
        .arg("-out")
        .arg(&pem_path)
        .output()
        .unwrap();
    assert!(text.status.success(), "{}", String::from_utf8_lossy(&text.stderr));
    let text = std::fs::read_to_string(&pem_path).unwrap();
    let verify = Command::new("openssl")
        .args(["verify", "-check_ss_sig", "-CAfile"])
        .arg(&pem_path)
        .arg(&pem_path)
        .output()
        .unwrap();
    assert!(verify.status.success(), "{}", String::from_utf8_lossy(&verify.stderr));
    for line in [
        "Signature Algorithm: rsassaPss",
        "Hash Algorithm: sha256",
        "Mask Algorithm: mgf1 with sha256",
        "Salt Length: 0x20",
        "Trailer Field: 0x01 (default)",
    ] {
        assert!(text.contains(line), "{line}: {text}");
    }
}

#[test]
fn the_default_for_a_key_follows_its_algorithm_identifier() {
    type Pss<H, P> = RSASSA_PSS<RSA2048, H, P>;
    let pss_sha256 = id::<Pss<SHA256, Conventional>, 256>();
    let unsupported = |key: &AlgorithmIdentifier<'_>| {
        assert_eq!(
            default_signature_algorithm(key),
            Err(PKIXError::UnsupportedKeyAlgorithm),
            "{key:?}"
        );
    };

    // RFC 4055 Section 3.3: an `id-RSASSA-PSS` key with no parameters limits nothing.
    let unlimited = AlgorithmIdentifier::new(x509_oid::ID_RSASSA_PSS);
    assert_eq!(default_signature_algorithm(&unlimited).unwrap(), pss_sha256);
    // One with parameters signs with its hash and MGF1 hash, each of the four, and a salt
    // at least as long as it asks for.
    for limited in [
        id::<Pss<SHA224, Conventional>, 256>(),
        pss_sha256.clone(),
        id::<Pss<SHA384, Conventional>, 256>(),
        id::<Pss<SHA512, Conventional>, 256>(),
    ] {
        assert_eq!(default_signature_algorithm(&limited).unwrap(), limited);
    }
    let shorter_salt = id::<Pss<SHA256, MGF1<SHA256, 20>>, 256>();
    assert_eq!(default_signature_algorithm(&shorter_salt).unwrap(), pss_sha256);
    let shorter_salt = id::<Pss<SHA384, MGF1<SHA384, 20>>, 256>();
    assert_eq!(
        default_signature_algorithm(&shorter_salt).unwrap(),
        id::<Pss<SHA384, Conventional>, 256>()
    );
    // A longer salt than the hash, another MGF1 hash and SHA-1 are not what is signed here.
    unsupported(&id::<Pss<SHA256, MGF1<SHA256, 33>>, 256>());
    unsupported(&id::<Pss<SHA256, MGF1<SHA1, 32>>, 256>());
    unsupported(&id::<Pss<SHA1, MGF1<SHA1, 20>>, 256>());
    // Parameters that are not RSASSA-PSS-params.
    unsupported(&AlgorithmIdentifier {
        algorithm: x509_oid::ID_RSASSA_PSS,
        parameters: Some(AlgorithmParameters::Null(bouncycastle_pkix::asn1::Null)),
    });

    // An Ed25519, Ed448 or ML-DSA key's identifier has no parameters (RFC 8410 Section 3,
    // RFC 9881 Section 2), and as it is written it is the signature's.
    for own in [
        x509_oid::ID_ED25519,
        x509_oid::ID_ED448,
        x509_oid::ID_ML_DSA_44,
        x509_oid::ID_ML_DSA_65,
        x509_oid::ID_ML_DSA_87,
    ] {
        let absent = AlgorithmIdentifier::new(own.clone());
        assert_eq!(default_signature_algorithm(&absent).unwrap(), absent);
        unsupported(&AlgorithmIdentifier {
            algorithm: own.clone(),
            parameters: Some(AlgorithmParameters::Null(bouncycastle_pkix::asn1::Null)),
        });
        unsupported(&AlgorithmIdentifier {
            algorithm: own,
            parameters: Some(AlgorithmParameters::OID(oid!("1.2.840.10045.3.1.7"))),
        });
    }

    // A key that does not sign, an algorithm that is not a key's, a curve not served, and
    // an EC key that names no curve.
    unsupported(&AlgorithmIdentifier::new(x509_oid::ID_X25519));
    unsupported(&AlgorithmIdentifier::new(x509_oid::ECDSA_WITH_SHA256));
    unsupported(&AlgorithmIdentifier::new(oid!("1.2.3.4")));
    unsupported(&AlgorithmIdentifier {
        algorithm: x509_oid::ID_EC_PUBLIC_KEY,
        parameters: Some(AlgorithmParameters::OID(oid!("1.3.132.0.33"))),
    });
    unsupported(&AlgorithmIdentifier::new(x509_oid::ID_EC_PUBLIC_KEY));
    // The curve's identifier under another algorithm is not an EC key.
    let p256 = any_key(&data("pkcs8_data", "ec-p256")).algorithm();
    unsupported(&AlgorithmIdentifier { algorithm: oid!("1.2.3.4"), parameters: p256.parameters });
}

/// A stand-in for a device's key: it names its own signature algorithm, counts what it is
/// asked to sign, and can refuse, report a length that is `over` more than it wrote, or
/// give its longest signature as `longer` than it is.
struct TokenKey {
    inside: AnyPrivateKey,
    chosen: Option<AlgorithmIdentifier<'static>>,
    refuses: bool,
    over: usize,
    longer: usize,
    asked: AtomicUsize,
}

impl TokenKey {
    fn new(inside: AnyPrivateKey) -> Self {
        TokenKey {
            inside,
            chosen: None,
            refuses: false,
            over: 0,
            longer: 0,
            asked: AtomicUsize::new(0),
        }
    }
}

impl PrivateKeyHandle for TokenKey {
    fn algorithm(&self) -> AlgorithmIdentifier<'static> {
        self.inside.algorithm()
    }

    fn max_signature_len(&self) -> usize {
        self.inside.max_signature_len() + self.longer
    }

    fn sign_out(
        &self,
        message: &[u8],
        algorithm: &AlgorithmIdentifier<'_>,
        rng: &mut dyn RNG,
        signature: &mut [u8],
    ) -> Result<usize, PKIXError> {
        self.asked.fetch_add(1, Ordering::Relaxed);
        if self.refuses {
            // What a key that fails may leave behind it.
            signature.fill(0x5A);
            return Err(PKIXError::NotAcceptedByPolicy);
        }
        Ok(self.inside.sign_out(message, algorithm, rng, signature)? + self.over)
    }

    fn signature_algorithm(&self) -> Result<AlgorithmIdentifier<'static>, PKIXError> {
        match &self.chosen {
            Some(chosen) => Ok(chosen.clone()),
            None => default_signature_algorithm(&self.algorithm()),
        }
    }
}

/// Several threads sign with one key, which each has as a `dyn PrivateKeyHandle`.
#[test]
fn one_handle_signs_in_several_threads() {
    let spki_der = data("pkcs8_data", "ec-p256-pub");
    let spki = decode_from_slice::<SubjectPublicKeyInfo<'_>>(&spki_der, &Config::DER).unwrap();
    let provider = AnyKeyVerifierProvider::from_spki(&spki).unwrap();
    let token = TokenKey::new(any_key(&data("pkcs8_data", "ec-p256")));
    let key: &dyn PrivateKeyHandle = &token;
    std::thread::scope(|threads| {
        for _ in 0..4 {
            threads.spawn(|| {
                let der = self_signed(key, &key.signature_algorithm().unwrap(), &spki);
                Certificate::from_der(&der).unwrap().verify_signature(&provider).unwrap();
            });
        }
    });
    assert_eq!(token.asked.load(Ordering::Relaxed), 4);
}

#[test]
fn a_handle_that_names_its_own_algorithm_signs_under_it() {
    let spki_der = data("pkcs8_data", "ec-p256-pub");
    let spki = decode_from_slice::<SubjectPublicKeyInfo<'_>>(&spki_der, &Config::DER).unwrap();
    let provider = AnyKeyVerifierProvider::from_spki(&spki).unwrap();
    let mut token = TokenKey::new(any_key(&data("pkcs8_data", "ec-p256")));
    let default = id::<ECDSA<P256, SHA256>, 64>();
    assert_eq!(token.signature_algorithm().unwrap(), default);
    let chosen = id::<ECDSA<P256, SHA384>, 64>();
    token.chosen = Some(chosen.clone());
    let key: &dyn PrivateKeyHandle = &token;
    assert_eq!(key.signature_algorithm().unwrap(), chosen);

    let der = self_signed(key, &key.signature_algorithm().unwrap(), &spki);
    let certificate = Certificate::from_der(&der).unwrap();
    assert_eq!(certificate.signature_algorithm.algorithm, x509_oid::ECDSA_WITH_SHA384);
    certificate.verify_signature(&provider).unwrap();
    assert_eq!(token.asked.load(Ordering::Relaxed), 1);

    // The CMS digest follows the algorithm the signer was given, not the key's default.
    let (mut rng, mut scratch) = (DefaultRNG::default(), [0u8; 8]);
    let signer = HandleSigner::new(key, &chosen, &mut rng, &mut scratch).unwrap();
    let sha384 = bouncycastle_pkix::operator::digest_identifier::<SHA384>().unwrap();
    assert_eq!(signer.digest_algorithm_identifier().unwrap(), sha384);
    let mut digest = [0u8; MAX_DIGEST_LEN];
    assert_eq!(signer.content_digest_out(CONTENT, &mut digest).unwrap(), 48);
    use bouncycastle_core::traits::HashOneShot;
    assert_eq!(digest[..48], SHA384::hash(CONTENT)[..]);
    // RSASSA-PSS's is the hash in its parameters, and RSASSA-PKCS1-v1_5's its own.
    for (algorithm, len) in [
        (id::<RSASSA_PSS<RSA2048, SHA512, Conventional>, 256>(), 64),
        (id::<RSASSA_PSS<RSA2048, SHA224, Conventional>, 256>(), 28),
        (id::<RSASSA_PKCS1_v1_5<RSA2048, SHA256>, 256>(), 32),
        (id::<Ed448, 114>(), 64),
    ] {
        let signer = HandleSigner::new(key, &algorithm, &mut rng, &mut scratch).unwrap();
        assert_eq!(signer.algorithm_identifier(), algorithm);
        assert_eq!(signer.content_digest_out(CONTENT, &mut digest).unwrap(), len);
    }
    let signer = HandleSigner::new(key, &id::<Ed448, 114>(), &mut rng, &mut scratch).unwrap();
    assert_eq!(
        signer.digest_algorithm_identifier().unwrap().algorithm,
        bouncycastle_pkix::operator::oid::ID_SHAKE256_LEN
    );
    // None of that asked the key anything.
    assert_eq!(token.asked.load(Ordering::Relaxed), 1);
}

/// An algorithm the caller chooses that is not the key's default: the certificate names it
/// and verifies under the key, and CMS signed-data does with the algorithm's digest.
#[test]
fn an_rsa_key_signs_under_an_algorithm_the_caller_chooses() {
    let key = any_key(&data("pkcs8_data", "rsa-2048"));
    let key: &dyn PrivateKeyHandle = &key;
    let spki_der = data("pkcs8_data", "rsa-2048-pub");
    let spki = decode_from_slice::<SubjectPublicKeyInfo<'_>>(&spki_der, &Config::DER).unwrap();
    let provider = AnyKeyVerifierProvider::from_spki(&spki).unwrap();
    let default = key.signature_algorithm().unwrap();
    let sid = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(&[0xAB; 20]));

    for (chosen, digest) in [
        (
            id::<RSASSA_PKCS1_v1_5<RSA2048, SHA256>, 256>(),
            bouncycastle_pkix::operator::digest_identifier::<SHA256>().unwrap(),
        ),
        (
            id::<RSASSA_PSS<RSA2048, SHA384, Conventional>, 256>(),
            bouncycastle_pkix::operator::digest_identifier::<SHA384>().unwrap(),
        ),
    ] {
        assert_ne!(chosen, default);
        let der = self_signed(key, &chosen, &spki);
        let certificate = Certificate::from_der(&der).unwrap();
        assert_eq!(certificate.signature_algorithm, chosen);
        assert_eq!(certificate.tbs().signature, chosen);
        certificate.verify_signature(&provider).unwrap();
        // And another value does not.
        let mut other = der.clone();
        *other.last_mut().unwrap() ^= 1;
        let other = Certificate::from_der(&other).unwrap();
        assert!(matches!(other.verify_signature(&provider), Err(PKIXError::Signature(_))));

        let (mut rng, mut gathered) = (DefaultRNG::default(), Vec::new());
        let signer = HandleSigner::new_vec_backed(key, &chosen, &mut rng, &mut gathered).unwrap();
        let message = sign_data(CONTENT, &sid, None, signer).unwrap();
        let info = ContentInfo::from_ber(&message, &mut []).unwrap();
        let signed = info.signed_data().unwrap();
        let signer_info = signed.signers().next().unwrap().unwrap();
        assert_eq!(signer_info.signature_algorithm, chosen);
        assert_eq!(signer_info.digest_algorithm, digest);
        signed.verify_signer(&signer_info, &provider).unwrap();
    }
}

#[test]
fn what_the_signer_refuses_and_what_the_key_refuses() {
    let token = TokenKey::new(any_key(&data("pkcs8_data", "ec-p256")));
    let key: &dyn PrivateKeyHandle = &token;
    let mut rng = DefaultRNG::default();
    let mut scratch = [0u8; 64];

    // An algorithm the crate writes no identifier for has no digest: refused when the
    // signer is made, the key not asked.
    let sha1_with_rsa = AlgorithmIdentifier {
        algorithm: x509_oid::SHA1_WITH_RSA_ENCRYPTION,
        parameters: Some(AlgorithmParameters::Null(bouncycastle_pkix::asn1::Null)),
    };
    for unknown in [
        sha1_with_rsa,
        AlgorithmIdentifier::new(oid!("1.2.3.4")),
        id::<RSASSA_PSS<RSA2048, SHA256, MGF1<SHA1, 32>>, 256>(),
        // ECDSA's identifier has no parameters.
        AlgorithmIdentifier {
            algorithm: x509_oid::ECDSA_WITH_SHA256,
            parameters: Some(AlgorithmParameters::Null(bouncycastle_pkix::asn1::Null)),
        },
    ] {
        let refused = HandleSigner::new(key, &unknown, &mut rng, &mut scratch).map(|_| ());
        assert_eq!(refused, Err(PKIXError::AlgorithmMismatch), "{unknown:?}");
        let refused =
            HandleSigner::new_vec_backed(key, &unknown, &mut rng, &mut Vec::new()).map(|_| ());
        assert_eq!(refused, Err(PKIXError::AlgorithmMismatch), "{unknown:?}");
    }
    assert_eq!(token.asked.load(Ordering::Relaxed), 0);

    // An algorithm that is known and is not the key's is the key's to refuse, at the end.
    let mut signer = HandleSigner::new(key, &id::<Ed25519, 64>(), &mut rng, &mut scratch).unwrap();
    signer.do_update(CONTENT);
    assert_eq!(token.asked.load(Ordering::Relaxed), 0);
    let mut value = [0xA5u8; 128];
    assert_eq!(signer.do_final_out(&mut value), Err(PKIXError::AlgorithmMismatch));
    assert_eq!(value, [0u8; 128]);
    assert_eq!(token.asked.load(Ordering::Relaxed), 1);

    // And so is any other refusal of the key's.
    let mut refusing = TokenKey::new(any_key(&data("pkcs8_data", "ec-p256")));
    refusing.refuses = true;
    let algorithm = refusing.signature_algorithm().unwrap();
    let mut signer = HandleSigner::new(&refusing, &algorithm, &mut rng, &mut scratch).unwrap();
    signer.do_update(CONTENT);
    let mut value = [0xA5u8; 128];
    assert_eq!(signer.do_final_out(&mut value), Err(PKIXError::NotAcceptedByPolicy));
    // Nothing of what the key wrote before it failed, or of what was there, is left.
    assert_eq!(value, [0u8; 128]);

    // A scratch that did not hold what was signed leaves nothing either.
    let mut short = [0u8; 4];
    let mut signer = HandleSigner::new(key, &algorithm, &mut rng, &mut short).unwrap();
    signer.do_update(CONTENT);
    let mut value = [0xA5u8; 128];
    assert!(signer.do_final_out(&mut value).is_err());
    assert_eq!(value, [0u8; 128]);

    // A value buffer shorter than the key's longest is reported by the key.
    let mut signer = HandleSigner::new(key, &algorithm, &mut rng, &mut scratch).unwrap();
    signer.do_update(CONTENT);
    let required = key.max_signature_len();
    let refused = signer.do_final_out(&mut [0u8; 8]);
    assert!(
        matches!(&refused, Err(PKIXError::ASN1(e))
            if matches!(e.kind(), ErrorKind::InsufficientSize { required: r } if *r == required)),
        "{refused:?}"
    );
}

/// A key that signs and then reports more octets than its buffer holds, or than it said its
/// longest signature is, has its signature refused: nothing is built around a value cut to
/// fit.
#[test]
fn a_length_the_key_reports_past_its_buffer_or_its_longest_is_refused() {
    let spki_der = data("eddsa_data", "ed25519-pub");
    let spki = decode_from_slice::<SubjectPublicKeyInfo<'_>>(&spki_der, &Config::DER).unwrap();
    let mut token = TokenKey::new(any_key(&data("eddsa_data", "ed25519")));
    let algorithm = token.signature_algorithm().unwrap();
    let refused = || {
        PKIXError::Signature(SignatureError::LengthError(
            "the key reported a signature longer than its buffer or its longest",
        ))
    };
    let mut rng = DefaultRNG::default();

    for over in [1, 64, usize::MAX - 64] {
        token.over = over;
        let key: &dyn PrivateKeyHandle = &token;

        // The signer itself, with a buffer of the key's longest and with a longer one, which
        // the length would fit and the key's longest does not allow. The value is not left.
        for room in [64, 64 + over.min(1024)] {
            let mut scratch = [0u8; 64];
            let mut signer = HandleSigner::new(key, &algorithm, &mut rng, &mut scratch).unwrap();
            signer.do_update(CONTENT);
            let mut value = vec![0xA5u8; room];
            assert_eq!(signer.do_final_out(&mut value), Err(refused()), "{over}");
            assert!(value.iter().all(|&b| b == 0), "{over}");
        }

        // A certificate, in a `Vec` and in a slice.
        let (mut gathered, mut n) = (Vec::new(), Vec::new());
        let signer =
            HandleSigner::new_vec_backed(key, &algorithm, &mut rng, &mut gathered).unwrap();
        let subject = name("signed through a handle", &mut n);
        let builder = || {
            let serial = Int::new(&[1]).unwrap();
            CertificateBuilder::self_signed(serial, subject.clone(), validity(), spki.clone())
        };
        assert_eq!(builder().sign(signer), Err(refused()), "{over}");
        let mut gathered = Vec::new();
        let signer =
            HandleSigner::new_vec_backed(key, &algorithm, &mut rng, &mut gathered).unwrap();
        let mut out = [0xA5u8; 1024];
        assert_eq!(builder().sign_out(signer, &mut out), Err(refused()), "{over}");
        assert!(out.iter().all(|&b| b == 0), "{over}");

        // CMS signed-data.
        let sid = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(&[0xAB; 20]));
        let mut gathered = Vec::new();
        let signer =
            HandleSigner::new_vec_backed(key, &algorithm, &mut rng, &mut gathered).unwrap();
        let message = sign_data(CONTENT, &sid, None, signer);
        let PKIXError::Signature(inside) = refused() else { unreachable!() };
        assert_eq!(message, Err(CMSError::Signature(inside)), "{over}");
    }
    assert_eq!(token.asked.load(Ordering::Relaxed), 15);

    // A length within the key's longest and past the buffer it was given.
    (token.over, token.longer) = (1, 8);
    let mut scratch = [0u8; 64];
    let mut signer = HandleSigner::new(&token, &algorithm, &mut rng, &mut scratch).unwrap();
    signer.do_update(CONTENT);
    let mut value = [0xA5u8; 64];
    assert_eq!(signer.do_final_out(&mut value), Err(refused()));
    assert_eq!(value, [0u8; 64]);

    // The same key reporting what it wrote signs.
    (token.over, token.longer) = (0, 0);
    let der = self_signed(&token, &algorithm, &spki);
    let provider = AnyKeyVerifierProvider::from_spki(&spki).unwrap();
    Certificate::from_der(&der).unwrap().verify_signature(&provider).unwrap();
}

#[test]
fn a_scratch_too_small_is_reported_with_the_length_that_was_needed() {
    let spki_der = data("eddsa_data", "ed25519-pub");
    let spki = decode_from_slice::<SubjectPublicKeyInfo<'_>>(&spki_der, &Config::DER).unwrap();
    let provider = AnyKeyVerifierProvider::from_spki(&spki).unwrap();
    let token = TokenKey::new(any_key(&data("eddsa_data", "ed25519")));
    let key: &dyn PrivateKeyHandle = &token;
    let algorithm = key.signature_algorithm().unwrap();
    let mut rng = DefaultRNG::default();
    let (head, tail) = CONTENT.split_at(5);

    for short in [0, 4, 5, CONTENT.len() - 1] {
        let mut scratch = vec![0u8; short];
        let mut signer = HandleSigner::new(key, &algorithm, &mut rng, &mut scratch).unwrap();
        signer.do_update(head);
        signer.do_update(tail);
        let refused = signer.do_final_out(&mut [0u8; 64]);
        assert!(
            matches!(&refused, Err(PKIXError::ASN1(e))
                if matches!(e.kind(), ErrorKind::InsufficientSize { required } if *required == CONTENT.len())),
            "{short}: {refused:?}"
        );
    }
    // The key was not asked to sign part of a message.
    assert_eq!(token.asked.load(Ordering::Relaxed), 0);

    // With the length reported it signs, and what it signed is all of what it was given.
    let verifies = |value: &[u8]| {
        use bouncycastle_pkix::operator::{ContentVerifier, ContentVerifierProvider};
        let mut verifier = provider.verifier(&algorithm, value).unwrap();
        verifier.do_update(CONTENT);
        verifier.do_verify_final().unwrap();
    };
    let mut scratch = vec![0u8; CONTENT.len()];
    let mut signer = HandleSigner::new(key, &algorithm, &mut rng, &mut scratch).unwrap();
    signer.do_update(head);
    signer.do_update(tail);
    let mut value = [0u8; 64];
    assert_eq!(signer.do_final_out(&mut value).unwrap(), 64);
    verifies(&value);
    assert_eq!(scratch, CONTENT);

    // A `Vec` is lengthened, from empty or from shorter than is needed, and what it held
    // past the message is not signed.
    for start in [0, 3, CONTENT.len() + 7] {
        let mut scratch = vec![0xA5u8; start];
        let mut signer =
            HandleSigner::new_vec_backed(key, &algorithm, &mut rng, &mut scratch).unwrap();
        signer.do_update(head);
        signer.do_update(tail);
        let mut value = [0u8; 64];
        assert_eq!(signer.do_final_out(&mut value).unwrap(), 64);
        verifies(&value);
        assert_eq!(scratch[..CONTENT.len()], *CONTENT);
        assert_eq!(scratch.len(), start.max(CONTENT.len()));
    }
}

/// Keys in memory under aliases, each with its chain.
struct Store {
    entries: Vec<(&'static str, AnyPrivateKey, Vec<u8>)>,
}

impl CredentialStore for Store {
    fn for_each_alias(&self, visit: &mut dyn FnMut(&str)) -> Result<(), PKIXError> {
        self.entries.iter().for_each(|(alias, ..)| visit(alias));
        Ok(())
    }

    fn credential(&self, alias: &str) -> Result<Option<Credential<'_>>, PKIXError> {
        let entry = self.entries.iter().find(|(name, ..)| *name == alias);
        Ok(entry.map(|(_, key, chain)| Credential::new(key, chain)))
    }
}

/// A certificate for `spki` issued by the key under `alias`, whatever kind of key and
/// store that is, under the algorithm the key names.
fn issue(store: &dyn CredentialStore, alias: &str, spki: &SubjectPublicKeyInfo<'_>) -> Vec<u8> {
    let credential = store.credential(alias).unwrap().unwrap();
    let own = Certificate::from_der(credential.iter_der().next().unwrap()).unwrap();
    let algorithm = credential.key().signature_algorithm().unwrap();
    let (mut rng, mut gathered, mut n) = (DefaultRNG::default(), Vec::new(), Vec::new());
    let signer =
        HandleSigner::new_vec_backed(credential.key(), &algorithm, &mut rng, &mut gathered)
            .unwrap();
    CertificateBuilder::new(
        Int::new(&[7]).unwrap(),
        own.tbs().subject.clone(),
        validity(),
        name("issued from a store", &mut n),
        spki.clone(),
    )
    .sign(signer)
    .unwrap()
}

#[test]
fn a_credential_found_by_alias_issues_a_certificate() {
    let subject_spki = data("pkcs8_data", "ec-p384-pub");
    let subject_spki =
        decode_from_slice::<SubjectPublicKeyInfo<'_>>(&subject_spki, &Config::DER).unwrap();
    let mut store = Store { entries: Vec::new() };
    for (alias, name) in [("ed", "ed25519"), ("ed448", "ed448")] {
        let certificate = data("eddsa_data", &format!("{name}-cert"));
        store.entries.push((alias, any_key(&data("eddsa_data", name)), certificate));
    }
    // An RSA key under a certificate made for it here.
    let rsa = any_key(&data("pkcs8_data", "rsa-2048"));
    let rsa_spki = data("pkcs8_data", "rsa-2048-pub");
    let rsa_spki = decode_from_slice::<SubjectPublicKeyInfo<'_>>(&rsa_spki, &Config::DER).unwrap();
    let rsa_certificate = self_signed(&rsa, &rsa.signature_algorithm().unwrap(), &rsa_spki);
    store.entries.push(("rsa", rsa, rsa_certificate));

    let store: &dyn CredentialStore = &store;
    for (alias, signature) in [
        ("ed", x509_oid::ID_ED25519),
        ("ed448", x509_oid::ID_ED448),
        ("rsa", x509_oid::ID_RSASSA_PSS),
    ] {
        let issued = issue(store, alias, &subject_spki);
        let issued = Certificate::from_der(&issued).unwrap();
        assert_eq!(issued.signature_algorithm.algorithm, signature);
        let credential = store.credential(alias).unwrap().unwrap();
        let issuer = Certificate::from_der(credential.iter_der().next().unwrap()).unwrap();
        assert_eq!(issued.tbs().issuer, issuer.tbs().subject);
        issued
            .verify_signature(&AnyKeyVerifierProvider::from_certificate(&issuer).unwrap())
            .unwrap();
    }
}
