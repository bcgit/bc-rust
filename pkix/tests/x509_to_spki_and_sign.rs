//! `SubjectPublicKey::to_spki` for every key type that has it, and the allocating `sign`
//! of each builder against its `sign_out`.

#![cfg(all(
    feature = "alloc",
    feature = "ecdh",
    feature = "mldsa",
    feature = "mlkem",
    feature = "rsa"
))]

use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_digest::sha2::{SHA256, SHA384};
use bouncycastle_ec::eccdh::ECCDHPrivateKey;
use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
use bouncycastle_ec::x448::X448PrivateKey;
use bouncycastle_ec::x25519::X25519PrivateKey;
use bouncycastle_ec::{Bp384r1, P256};
use bouncycastle_modexp::rsa::rsa_2048::{RSA2048_PKCS1_v1_5_SHA256, RSA2048_PSS_SHA256};
use bouncycastle_modexp::rsa::{RSA2048, RSAKEMPrivateKey, RSAPrivateKey};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{ErrorKind, GeneralizedTime, Int, SequenceOf, encode_to_slice, oid};
use bouncycastle_pkix::operator::{DeterministicKeySigner, KeyVerifierProvider};
use bouncycastle_pkix::pkcs::{CertificationRequest, CertificationRequestBuilder};
use bouncycastle_pkix::tsp::{MessageImprint, TimeStampReq, TimeStampResp, TimeStampTokenBuilder};
use bouncycastle_pkix::x509::algorithms::{
    SubjectPublicKey, ec_subject_public_key_info, rsa_public_key_out, rsa_subject_public_key_info,
};
use bouncycastle_pkix::x509::{
    CRLBuilder, Certificate, CertificateBuilder, CertificateList, ExtensionsBuilder, NameBuilder,
    RevokedCertificate, Time, Validity, oid as x509_oid,
};
use bouncycastle_pqc::mldsa::{MLDSA44PrivateKey, MLDSA65PrivateKey, MLDSA87PrivateKey};
use bouncycastle_pqc::mlkem::{MLKEM512PrivateKey, MLKEM768PrivateKey, MLKEM1024PrivateKey};
use bouncycastle_rng::DefaultRNG;

/// The key written and read back is the key, the encoding is the scratch's front and no
/// more of it than the key's, and a scratch one octet short is refused.
fn round_trip<K: SubjectPublicKey + PartialEq + core::fmt::Debug>(key: &K) -> Vec<u8> {
    let mut scratch = [0xA5u8; 4096];
    let spki = key.to_spki(&mut scratch).unwrap();
    assert_eq!(&K::from_spki(&spki).unwrap(), key);
    assert_eq!(spki.subject_public_key.unused_bits(), 0);
    let len = spki.subject_public_key.data().len();
    let mut der = [0u8; 4096];
    let der = encode_to_slice(&spki, &mut der).unwrap().to_vec();
    assert!(scratch[len..].iter().all(|&b| b == 0xA5), "written past the key");

    let mut exact = vec![0u8; len];
    assert_eq!(K::from_spki(&key.to_spki(&mut exact).unwrap()).unwrap(), *key);
    let short = key.to_spki(&mut exact[..len - 1]);
    assert!(
        matches!(&short, Err(PKIXError::ASN1(e)) if matches!(e.kind(), ErrorKind::InsufficientSize { .. })),
        "{short:?}"
    );

    // The constant serves every key of the type, and the growing form sizes a `Vec` by
    // it, whatever the `Vec` held.
    let mut sized = vec![0u8; K::SPKI_SCRATCH_LEN];
    assert_eq!(K::from_spki(&key.to_spki(&mut sized).unwrap()).unwrap(), *key);
    for mut grown in [Vec::new(), vec![0xFF; 3], vec![0xFF; 5000]] {
        let spki = key.to_spki_vec_backed(&mut grown).unwrap();
        let mut again = [0u8; 4096];
        assert_eq!(encode_to_slice(&spki, &mut again).unwrap(), der);
    }
    der
}

#[test]
fn every_key_type_writes_what_it_reads() {
    let mut rng = DefaultRNG::default();
    let (ec, _) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    let der = round_trip(&ec);
    // The same octets as the function over the key's encoding.
    use bouncycastle_core::traits::PublicKey;
    let point = ec.encode();
    let mut expected = [0u8; 128];
    let by_function = ec_subject_public_key_info::<P256>(&point).unwrap();
    assert_eq!(der, encode_to_slice(&by_function, &mut expected).unwrap());

    round_trip(&ECDSAPrivateKey::<Bp384r1, SHA384>::generate(&mut rng).unwrap().0);
    round_trip(&ECCDHPrivateKey::<P256>::generate(&mut rng).unwrap().0);
    round_trip(&X25519PrivateKey::generate(&mut rng).unwrap().0);
    round_trip(&X448PrivateKey::generate(&mut rng).unwrap().0);
    round_trip(&MLDSA44PrivateKey::generate(&mut rng).unwrap().0);
    round_trip(&MLDSA65PrivateKey::generate(&mut rng).unwrap().0);
    round_trip(&MLDSA87PrivateKey::generate(&mut rng).unwrap().0);
    round_trip(&MLKEM512PrivateKey::generate(&mut rng).unwrap().0);
    round_trip(&MLKEM768PrivateKey::generate(&mut rng).unwrap().0);
    round_trip(&MLKEM1024PrivateKey::generate(&mut rng).unwrap().0);
}

/// The three RSA key types write `rsaEncryption` over the same `RSAPublicKey`.
#[test]
fn rsa_keys_write_rsa_encryption() {
    let mut rng = DefaultRNG::default();
    let (pk, _) = RSAPrivateKey::<RSA2048_PKCS1_v1_5_SHA256>::generate(&mut rng).unwrap();
    let der = round_trip(&pk);
    let mut key = [0u8; 300];
    let len = rsa_public_key_out(pk.components(), &mut key).unwrap();
    let mut expected = [0u8; 512];
    let by_function = rsa_subject_public_key_info(&key[..len]).unwrap();
    assert_eq!(der, encode_to_slice(&by_function, &mut expected).unwrap());

    let (pss, _) = RSAPrivateKey::<RSA2048_PSS_SHA256>::generate(&mut rng).unwrap();
    let mut scratch = [0u8; 300];
    assert_eq!(pss.to_spki(&mut scratch).unwrap().algorithm.algorithm, x509_oid::RSA_ENCRYPTION);
    round_trip(&pss);
    let (kem, _) = RSAKEMPrivateKey::<RSA2048>::generate(&mut rng).unwrap();
    let mut scratch = [0u8; 300];
    assert_eq!(kem.to_spki(&mut scratch).unwrap().algorithm.algorithm, x509_oid::RSA_ENCRYPTION);
    round_trip(&kem);
}

/// With a deterministic signer, `sign` returns the octets `sign_out` writes, for each
/// builder; `Validity::new` is the two fields.
#[test]
fn sign_returns_what_sign_out_writes() {
    let mut rng = DefaultRNG::default();
    let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    let signer = || DeterministicKeySigner::new(&sk).unwrap();
    let mut spki_scratch = [0u8; 128];
    let spki = pk.to_spki(&mut spki_scratch).unwrap();
    let mut name_scratch = [0u8; 64];
    let name = NameBuilder::new(&mut name_scratch).with_common_name("TSA").finish().unwrap();
    let (from, to) =
        (Time::new(2026, 1, 1, 0, 0, 0).unwrap(), Time::new(2027, 1, 1, 0, 0, 0).unwrap());
    let validity = Validity::new(from.clone(), to.clone());
    assert_eq!(validity, Validity { not_before: from.clone(), not_after: to.clone() });
    let mut extensions_scratch = [0u8; 64];
    let extensions = ExtensionsBuilder::new(&mut extensions_scratch)
        .with_extended_key_usage(true, &[x509_oid::ID_KP_TIME_STAMPING])
        .finish()
        .unwrap();
    let mut out = vec![0u8; 4096];

    let builder = CertificateBuilder::self_signed(
        Int::new(&[1]).unwrap(),
        name.clone(),
        validity,
        spki.clone(),
    )
    .with_extensions(extensions);
    let certificate = builder.clone().sign(signer()).unwrap();
    let len = builder.sign_out(signer(), &mut out).unwrap();
    assert_eq!(certificate, out[..len]);
    let read = Certificate::from_der(&certificate).unwrap();
    read.verify_signature(&KeyVerifierProvider::new(&pk)).unwrap();
    assert!(read.extensions().is_some());
    assert_eq!(read.extensions(), read.tbs().extensions.as_ref());

    let revoked = [RevokedCertificate::new(Int::new(&[9]).unwrap(), from.clone())];
    let builder = CRLBuilder::new(name.clone(), from)
        .with_next_update(to)
        .with_revoked_certificates(SequenceOf::from_slice(&revoked));
    let crl = builder.clone().sign(signer()).unwrap();
    let len = builder.sign_out(signer(), &mut out).unwrap();
    assert_eq!(crl, out[..len]);
    CertificateList::from_der(&crl).unwrap();

    let builder = CertificationRequestBuilder::new(name, spki);
    let request = builder.clone().sign(signer()).unwrap();
    let len = builder.sign_out(signer(), &mut out).unwrap();
    assert_eq!(request, out[..len]);
    CertificationRequest::from_der(&request).unwrap();

    // The time-stamp token and response, the certificate carried and not.
    for cert_req in [true, false] {
        let request = TimeStampReq::new(MessageImprint::new(
            bouncycastle_pkix::operator::oid::ID_SHA256,
            &[0x11; 32],
        ))
        .with_cert_req(cert_req);
        let builder = || {
            TimeStampTokenBuilder::for_request(
                &certificate,
                &request,
                oid!("1.2.3.4"),
                Int::new(&[5]).unwrap(),
                GeneralizedTime::new(2026, 6, 1, 0, 0, 0, 0).unwrap(),
            )
            .unwrap()
        };
        let token = builder().sign(signer()).unwrap();
        let len = builder().sign_out(signer(), &mut out).unwrap();
        assert_eq!(token, out[..len]);
        let response = builder().sign_response(signer()).unwrap();
        let len = builder().sign_response_out(signer(), &mut out).unwrap();
        assert_eq!(response, out[..len]);
        TimeStampResp::from_ber(&response, &mut []).unwrap().validate(&request).unwrap();
    }

    // A refusal is the builder's own, with nothing returned.
    let mut empty_scratch = [0u8; 8];
    let empty = bouncycastle_pkix::x509::Name::from_rdns(&[], &mut empty_scratch).unwrap();
    let refused = CRLBuilder::new(empty, Time::new(2026, 1, 1, 0, 0, 0).unwrap()).sign(signer());
    assert!(matches!(refused, Err(PKIXError::InvalidForCreation(_))), "{refused:?}");
}
