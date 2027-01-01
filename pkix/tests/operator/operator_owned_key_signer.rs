//! `OwnedKeySigner`: a `ContentSigner` that owns its key, under the key's own choice of
//! signature algorithm or the caller's. What it signs, a certificate, a CRL, a
//! certification request and CMS signed-data, verifies with `AnyKeyVerifierProvider` under
//! the public key OpenSSL gave for the key (`pkcs8_data`, `eddsa_data`).
#![cfg(all(
    feature = "ecdsa",
    feature = "eddsa",
    feature = "mldsa",
    feature = "rsa",
    feature = "std"
))]

use bouncycastle_core::traits::{KeyPairGenerator, PublicKey};
use bouncycastle_digest::sha2::{SHA256, SHA384, SHA512};
use bouncycastle_ec::ecdsa::ECDSA;
use bouncycastle_ec::ed448::Ed448;
use bouncycastle_ec::ed25519::Ed25519;
use bouncycastle_ec::{P256, P384, P521};
use bouncycastle_modexp::rsa::{Conventional, MGF1, RSA2048, RSASSA_PKCS1_v1_5, RSASSA_PSS};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{
    Config, Int, OctetString, decode_from_slice, definite_len, encode_to_slice, oid,
};
use bouncycastle_pkix::cms::{
    ContentInfo, SEGMENT_OVERHEAD, SignedDataBuilder, SignedDataStreamBuilder,
    SignedDataStreamWriter, SignerIdentifier, sign_data,
};
use bouncycastle_pkix::operator::{
    AnyKeyVerifierProvider, AnyPrivateKey, ContentSigner, ContentVerifier, ContentVerifierProvider,
    HandleSigner, MAX_DIGEST_LEN, OwnedKeySigner, PKIXSignatureAlgorithm, PrivateKeyHandle,
};
use bouncycastle_pkix::pkcs::{CertificationRequest, CertificationRequestBuilder, PrivateKeyInfo};
use bouncycastle_pkix::x509::algorithms::ml_dsa_subject_public_key_info;
use bouncycastle_pkix::x509::{
    AlgorithmIdentifier, CRLBuilder, Certificate, CertificateBuilder, CertificateList, Name,
    NameBuilder, SubjectPublicKeyInfo, Time, Validity,
};
use bouncycastle_pqc::mldsa::{
    MLDSA44, MLDSA44_SIG_LEN, MLDSA44PrivateKey, MLDSA65, MLDSA65_SIG_LEN, MLDSA65PrivateKey,
    MLDSA87, MLDSA87_SIG_LEN, MLDSA87PrivateKey,
};
use bouncycastle_rng::DefaultRNG;

const CONTENT: &[u8] = b"content signed by a key its signer owns";

fn data(dir: &str, name: &str) -> Vec<u8> {
    let path = format!("{}/tests/{dir}/{name}.der", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn id<A: PKIXSignatureAlgorithm<N>, const N: usize>() -> AlgorithmIdentifier<'static> {
    A::algorithm_identifier()
}

fn boxed(der: &[u8]) -> Box<AnyPrivateKey> {
    AnyPrivateKey::from_private_key_info_boxed(&PrivateKeyInfo::from_der(der).unwrap()).unwrap()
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

/// The key in `key_der` signs, through an `OwnedKeySigner` made from its `PrivateKeyInfo`,
/// under the algorithm the key names, `expected`: a certificate, a CRL, a certification
/// request and CMS signed-data, built, in one call and as a stream, each of which verifies
/// under `spki_der`.
fn signs_everything(key_der: &[u8], spki_der: &[u8], expected: &AlgorithmIdentifier<'static>) {
    let info = PrivateKeyInfo::from_der(key_der).unwrap();
    let spki = decode_from_slice::<SubjectPublicKeyInfo<'_>>(spki_der, &Config::DER).unwrap();
    let provider = AnyKeyVerifierProvider::from_spki(&spki).unwrap();
    let mut rng = DefaultRNG::default();

    // The signer says what it was made with: the key's algorithm and its longest value,
    // and the digest `HandleSigner` pairs with the algorithm.
    let key = boxed(key_der);
    let (longest, mut handle_rng) = (key.max_signature_len(), DefaultRNG::default());
    let handle = HandleSigner::new(&*key, expected, &mut handle_rng, &mut []).unwrap();
    let signer = OwnedKeySigner::from_private_key_info(&info, &mut rng).unwrap();
    assert_eq!(signer.algorithm_identifier(), *expected);
    assert_eq!(signer.max_signature_value_len(), longest);
    let digest_algorithm = signer.digest_algorithm_identifier().unwrap();
    assert_eq!(digest_algorithm, handle.digest_algorithm_identifier().unwrap());
    let (mut digest, mut handle_digest) = ([0u8; MAX_DIGEST_LEN], [0u8; MAX_DIGEST_LEN]);
    let digest_len = signer.content_digest_out(CONTENT, &mut digest).unwrap();
    assert_eq!(handle.content_digest_out(CONTENT, &mut handle_digest).unwrap(), digest_len);
    assert_eq!(digest, handle_digest);

    // A certificate, with the signer just described.
    let mut n = Vec::new();
    let subject = name("signed by an owned key", &mut n);
    let der = CertificateBuilder::self_signed(
        Int::new(&[1]).unwrap(),
        subject.clone(),
        validity(),
        spki.clone(),
    )
    .sign(signer)
    .unwrap();
    let certificate = Certificate::from_der(&der).unwrap();
    assert_eq!(certificate.signature_algorithm, *expected);
    certificate.verify_signature(&provider).unwrap();

    // A CRL, into a slice.
    let mut out = vec![0u8; 16384];
    let signer = OwnedKeySigner::from_private_key_info(&info, &mut rng).unwrap();
    let len = CRLBuilder::new(subject.clone(), Time::new(2026, 12, 14, 0, 0, 0).unwrap())
        .sign_out(signer, &mut out)
        .unwrap();
    let crl = CertificateList::from_der(&out[..len]).unwrap();
    assert_eq!(crl.signature_algorithm, *expected);
    crl.verify_signature(&provider).unwrap();

    // A certification request.
    let signer = OwnedKeySigner::from_private_key_info(&info, &mut rng).unwrap();
    let der = CertificationRequestBuilder::new(subject, spki.clone()).sign(signer).unwrap();
    CertificationRequest::from_der(&der).unwrap().verify_signature(&provider).unwrap();

    // CMS signed-data from a builder, and in one call, the key in a box of the caller's.
    let sid = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(&[0xAB; 20]));
    let mut scratch = Vec::new();
    let mut builder = SignedDataBuilder::new_vec_backed(CONTENT, &mut scratch);
    let signer = OwnedKeySigner::from_private_key_info(&info, &mut rng).unwrap();
    builder.add_signer(&sid, signer).unwrap();
    let built = builder.finish().unwrap();
    let signer = OwnedKeySigner::new(boxed(key_der), expected, &mut rng).unwrap();
    let in_one = sign_data(CONTENT, &sid, None, signer).unwrap();
    for message in [built, in_one] {
        let info = ContentInfo::from_ber(&message, &mut []).unwrap();
        let signed = info.signed_data().unwrap();
        let signer_info = signed.signers().next().unwrap().unwrap();
        assert_eq!(signer_info.digest_algorithm, digest_algorithm);
        assert_eq!(signer_info.signature_algorithm, *expected);
        signed.verify_signer(&signer_info, &provider).unwrap();
    }

    // And as a stream, the content's digest computed by the signer.
    let signer = OwnedKeySigner::from_private_key_info(&info, &mut rng).unwrap();
    let mut builder = SignedDataStreamBuilder::<2>::new_bounded();
    builder.add_signer(&sid, &signer).unwrap();
    let mut message = Vec::new();
    let mut out = vec![0u8; 16384 + SEGMENT_OVERHEAD];
    let (len, mut writer) = builder.start_stream_out(&mut out).unwrap();
    message.extend_from_slice(&out[..len]);
    let len = writer.update_out(CONTENT, &mut out).unwrap();
    message.extend_from_slice(&out[..len]);
    let len = writer.signer_out(&sid, signer, &digest[..digest_len], &mut out).unwrap();
    message.extend_from_slice(&out[..len]);
    let len = writer.finish_out(&mut out[..SignedDataStreamWriter::FINISH_LEN]).unwrap();
    message.extend_from_slice(&out[..len]);
    let mut read = vec![0u8; definite_len(message.len())];
    let info = ContentInfo::from_ber(&message, &mut read).unwrap();
    let signed = info.signed_data().unwrap();
    assert_eq!(signed.content(), Some(CONTENT));
    let signer_info = signed.signers().next().unwrap().unwrap();
    signed.verify_signer(&signer_info, &provider).unwrap();
}

#[test]
fn ec_keys_sign_under_ecdsa_with_the_hash_of_the_curves_size() {
    for (name, expected) in [
        ("ec-p256", id::<ECDSA<P256, SHA256>, 64>()),
        ("ec-p384", id::<ECDSA<P384, SHA384>, 96>()),
        ("ec-p521", id::<ECDSA<P521, SHA512>, 132>()),
    ] {
        let spki = data("pkcs8_data", &format!("{name}-pub"));
        signs_everything(&data("pkcs8_data", name), &spki, &expected);
    }
}

#[test]
fn edwards_curve_and_ml_dsa_keys_sign_under_their_own_algorithm() {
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
fn rsa_keys_sign_under_rsassa_pss_with_sha256() {
    let expected = id::<RSASSA_PSS<RSA2048, SHA256, Conventional>, 256>();
    for name in ["rsa-2048", "rsa-3072", "rsa-4096"] {
        let spki = data("pkcs8_data", &format!("{name}-pub"));
        signs_everything(&data("pkcs8_data", name), &spki, &expected);
    }
}

/// An algorithm the caller chooses that is not the key's default: the certificate names it
/// and verifies under the key.
#[test]
fn an_rsa_key_signs_under_an_algorithm_the_caller_chooses() {
    let spki_der = data("pkcs8_data", "rsa-2048-pub");
    let spki = decode_from_slice::<SubjectPublicKeyInfo<'_>>(&spki_der, &Config::DER).unwrap();
    let provider = AnyKeyVerifierProvider::from_spki(&spki).unwrap();
    let key_der = data("pkcs8_data", "rsa-2048");
    let default = boxed(&key_der).signature_algorithm().unwrap();
    let mut rng = DefaultRNG::default();
    for chosen in [
        id::<RSASSA_PKCS1_v1_5<RSA2048, SHA256>, 256>(),
        id::<RSASSA_PSS<RSA2048, SHA384, Conventional>, 256>(),
    ] {
        assert_ne!(chosen, default);
        let signer = OwnedKeySigner::new(boxed(&key_der), &chosen, &mut rng).unwrap();
        assert_eq!(signer.algorithm_identifier(), chosen);
        let mut n = Vec::new();
        let subject = name("signed by an owned key", &mut n);
        let serial = Int::new(&[1]).unwrap();
        let der = CertificateBuilder::self_signed(serial, subject, validity(), spki.clone())
            .sign(signer)
            .unwrap();
        let certificate = Certificate::from_der(&der).unwrap();
        assert_eq!(certificate.signature_algorithm, chosen);
        certificate.verify_signature(&provider).unwrap();
    }
}

/// What is signed is all of what was given, in pieces of any length, and nothing else.
#[test]
fn a_message_given_in_pieces_is_signed_whole() {
    let key_der = data("eddsa_data", "ed25519");
    let info = PrivateKeyInfo::from_der(&key_der).unwrap();
    let spki_der = data("eddsa_data", "ed25519-pub");
    let spki = decode_from_slice::<SubjectPublicKeyInfo<'_>>(&spki_der, &Config::DER).unwrap();
    let provider = AnyKeyVerifierProvider::from_spki(&spki).unwrap();
    let message: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
    let mut rng = DefaultRNG::default();
    // Ed25519 is deterministic: one value for the message, however it is given.
    let whole =
        OwnedKeySigner::from_private_key_info(&info, &mut rng).unwrap().sign(&message).unwrap();
    let mut verifier = provider.verifier(&id::<Ed25519, 64>(), &whole).unwrap();
    verifier.do_update(&message);
    verifier.do_verify_final().unwrap();
    for pieces in [&[0usize, 1, 2, 3, 4990, 4][..], &[4096, 0, 904], &[1; 40]] {
        let mut signer = OwnedKeySigner::from_private_key_info(&info, &mut rng).unwrap();
        let mut rest = &message[..];
        for len in pieces {
            let (piece, after) = rest.split_at(*len);
            signer.do_update(piece);
            rest = after;
        }
        let given = message.len() - rest.len();
        let mut value = [0u8; 64];
        assert_eq!(signer.do_final_out(&mut value).unwrap(), 64);
        let expected = OwnedKeySigner::from_private_key_info(&info, &mut rng)
            .unwrap()
            .sign(&message[..given])
            .unwrap();
        assert_eq!(value[..], expected[..], "{pieces:?}");
        assert_eq!(given == message.len(), value[..] == whole[..], "{pieces:?}");
    }
    // Nothing given is the empty message.
    let signer = OwnedKeySigner::from_private_key_info(&info, &mut rng).unwrap();
    let mut value = [0u8; 64];
    assert_eq!(signer.do_final_out(&mut value).unwrap(), 64);
    let mut verifier = provider.verifier(&id::<Ed25519, 64>(), &value).unwrap();
    verifier.do_update(&[]);
    verifier.do_verify_final().unwrap();
}

/// A certificate signed with the key in `key_der`, under the key's own algorithm, verifies
/// under `spki_der`, and names the algorithm returned.
#[cfg(any(feature = "slhdsa", feature = "sm2"))]
fn signs_a_certificate(key_der: &[u8], spki_der: &[u8]) -> AlgorithmIdentifier<'static> {
    let info = PrivateKeyInfo::from_der(key_der).unwrap();
    let spki = decode_from_slice::<SubjectPublicKeyInfo<'_>>(spki_der, &Config::DER).unwrap();
    let provider = AnyKeyVerifierProvider::from_spki(&spki).unwrap();
    let mut rng = DefaultRNG::default();
    let signer = OwnedKeySigner::from_private_key_info(&info, &mut rng).unwrap();
    let algorithm = signer.algorithm_identifier();
    assert_eq!(algorithm, boxed(key_der).signature_algorithm().unwrap());
    let mut n = Vec::new();
    let subject = name("signed by an owned key", &mut n);
    let serial = Int::new(&[1]).unwrap();
    let der = CertificateBuilder::self_signed(serial, subject, validity(), spki.clone())
        .sign(signer)
        .unwrap();
    let certificate = Certificate::from_der(&der).unwrap();
    assert_eq!(certificate.signature_algorithm, algorithm);
    certificate.verify_signature(&provider).unwrap();
    algorithm
}

#[cfg(feature = "slhdsa")]
#[test]
fn an_slh_dsa_key_signs_under_its_own_algorithm() {
    use bouncycastle_pkix::pkcs::algorithms::ExportablePrivateKey;
    use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
    use bouncycastle_pqc::slhdsa::SLHDSA_SHA2_128fPrivateKey;

    let (pk, sk) = SLHDSA_SHA2_128fPrivateKey::generate(&mut DefaultRNG::default()).unwrap();
    let mut scratch = [0u8; SLHDSA_SHA2_128fPrivateKey::PRIVATE_KEY_INFO_SCRATCH_LEN];
    let info = sk.to_private_key_info(&mut scratch).unwrap();
    let mut key_der = vec![0u8; info.encoded_len().unwrap()];
    info.encode_out(&mut key_der).unwrap();
    let (mut scratch, mut spki_der) = ([0u8; 32], [0u8; 64]);
    let spki = pk.to_spki(&mut scratch).unwrap();
    let spki_der = encode_to_slice(&spki, &mut spki_der).unwrap();
    let algorithm = signs_a_certificate(&key_der, spki_der);
    assert_eq!(algorithm, spki.algorithm);
}

#[cfg(feature = "sm2")]
#[test]
fn an_sm2_key_signs_under_sm2_with_sm3() {
    let data = |name| {
        let path = format!("{}/tests/sm2_data/{name}", env!("CARGO_MANIFEST_DIR"));
        std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
    };
    let certificate = data("ee.der");
    let spki = Certificate::from_der(&certificate).unwrap().subject_public_key_info().clone();
    let mut spki_der = [0u8; 128];
    let spki_der = encode_to_slice(&spki, &mut spki_der).unwrap();
    let algorithm = signs_a_certificate(&data("ee.p8.der"), spki_der);
    assert_eq!(algorithm.algorithm, bouncycastle_pkix::x509::oid::SM2_WITH_SM3);
}

/// A signature shorter than the buffer it is written to leaves the rest of it zero.
#[test]
fn the_buffer_past_a_signature_is_zero() {
    let info_der = data("eddsa_data", "ed25519");
    let info = PrivateKeyInfo::from_der(&info_der).unwrap();
    let mut rng = DefaultRNG::default();
    let mut signer = OwnedKeySigner::from_private_key_info(&info, &mut rng).unwrap();
    signer.do_update(CONTENT);
    let mut value = [0xA5u8; 100];
    assert_eq!(signer.do_final_out(&mut value).unwrap(), 64);
    assert_eq!(value[64..], [0u8; 36]);
}

#[test]
fn what_the_signer_refuses_and_what_the_key_refuses() {
    let mut rng = DefaultRNG::default();
    let key_der = data("pkcs8_data", "ec-p256");

    // A key of a kind that does not sign, and one that is not a key.
    for unsupported in ["x25519", "rsa-1024", "ml-kem-768-seed"] {
        let der = data("pkcs8_data", unsupported);
        let info = PrivateKeyInfo::from_der(&der).unwrap();
        let refused = OwnedKeySigner::from_private_key_info(&info, &mut rng).map(|_| ());
        assert_eq!(refused, Err(PKIXError::UnsupportedKeyAlgorithm), "{unsupported}");
    }
    let bad = data("pkcs8_data", "ml-dsa-44-bad-both");
    let info = PrivateKeyInfo::from_der(&bad).unwrap();
    let refused = OwnedKeySigner::from_private_key_info(&info, &mut rng).map(|_| ());
    assert!(matches!(refused, Err(PKIXError::Signature(_))), "{refused:?}");

    // An algorithm the crate writes no identifier for is refused when the signer is made.
    for unknown in [
        AlgorithmIdentifier::new(oid!("1.2.3.4")),
        id::<RSASSA_PSS<RSA2048, SHA256, MGF1<bouncycastle_digest::sha1::SHA1, 32>>, 256>(),
    ] {
        let refused = OwnedKeySigner::new(boxed(&key_der), &unknown, &mut rng).map(|_| ());
        assert_eq!(refused, Err(PKIXError::AlgorithmMismatch), "{unknown:?}");
    }

    // One that is known and is not the key's is the key's to refuse, at the end, and
    // nothing of what was in the buffer is left.
    for other in [id::<Ed25519, 64>(), id::<RSASSA_PKCS1_v1_5<RSA2048, SHA256>, 256>()] {
        let mut signer = OwnedKeySigner::new(boxed(&key_der), &other, &mut rng).unwrap();
        signer.do_update(CONTENT);
        let mut value = [0xA5u8; 128];
        assert_eq!(signer.do_final_out(&mut value), Err(PKIXError::AlgorithmMismatch));
        assert_eq!(value, [0u8; 128]);
    }

    // A value buffer shorter than the key's longest is reported by the key.
    let info = PrivateKeyInfo::from_der(&key_der).unwrap();
    let mut signer = OwnedKeySigner::from_private_key_info(&info, &mut rng).unwrap();
    let required = signer.max_signature_value_len();
    signer.do_update(CONTENT);
    let mut value = [0xA5u8; 8];
    let refused = signer.do_final_out(&mut value);
    assert!(
        matches!(&refused, Err(PKIXError::ASN1(e))
            if matches!(e.kind(), bouncycastle_pkix::asn1::ErrorKind::InsufficientSize { required: r } if *r == required)),
        "{refused:?}"
    );
    assert_eq!(value, [0u8; 8]);
}
