//! SLH-DSA in certificates, CRLs, private keys and CMS (RFC 9909, RFC 9814): RFC 9909
//! Appendix C's public key, private key and certificate (`slhdsa_data/rfc9909_c3.pem` is
//! C.3's), what every parameter set reads, writes and refuses, and what is signed here.
#![cfg(all(feature = "slhdsa", feature = "std"))]

#[path = "x509_common/mod.rs"]
mod common;

use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::signature_key::{
    DeterministicOneShotSigningKey, OneShotSigningKey, OneShotVerifyingKey,
};
use bouncycastle_core::traits::{
    AlgorithmOID, HashAlgParams, HashOneShot, KeyPairGenerator, PrivateKey, PublicKey,
};
use bouncycastle_digest::sha2::{SHA256, SHA384, SHA512};
use bouncycastle_digest::sha3::{SHAKE128, SHAKE256};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{
    BitString, Config, ErrorKind, Int, Null, OctetString, decode_from_slice, encode_to_slice,
};
use bouncycastle_pkix::cms::{CMSError, ContentInfo, SignedDataBuilder, SignerIdentifier, oid};
use bouncycastle_pkix::operator::algorithms::SLHDSAParameterSet;
use bouncycastle_pkix::operator::slhdsa::SLHDSAKeyVerifierProvider;
use bouncycastle_pkix::operator::{
    AnyKeyVerifierProvider, AnyPrivateKey, ContentSigner, ContentVerifier, ContentVerifierProvider,
    OnePassVerifierProvider, OneShotKeySigner, PKIXSignatureAlgorithm, PrivateKeyHandle,
    RandomizedOneShotKeySigner, WithDigest, default_signature_algorithm, digest_identifier,
};
use bouncycastle_pkix::pkcs::PrivateKeyInfo;
use bouncycastle_pkix::pkcs::algorithms::ExportablePrivateKey;
use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
use bouncycastle_pkix::x509::{
    AlgorithmIdentifier, AlgorithmParameters, CRLBuilder, Certificate, CertificateBuilder,
    CertificateList, NameBuilder, SubjectPublicKeyInfo, Time, Validity, oid as x509_oid,
};
use bouncycastle_pqc::slhdsa::{
    PrivateKeyLen, PublicKeyLen, SLHDSA, SLHDSA_SHA2_128f_SIG_LEN, SLHDSA_SHA2_128fParams,
    SLHDSA_SHA2_128fPrivateKey, SLHDSA_SHA2_128s, SLHDSA_SHA2_128s_SIG_LEN, SLHDSA_SHA2_128sParams,
    SLHDSA_SHA2_128sPrivateKey, SLHDSA_SHA2_128sPublicKey, SLHDSA_SHA2_192fParams,
    SLHDSA_SHA2_192sParams, SLHDSA_SHA2_256fParams, SLHDSA_SHA2_256sParams,
    SLHDSA_SHAKE_128fParams, SLHDSA_SHAKE_128sParams, SLHDSA_SHAKE_192fParams,
    SLHDSA_SHAKE_192sParams, SLHDSA_SHAKE_256fParams, SLHDSA_SHAKE_256sParams, SLHDSAPrivateKey,
    SLHDSAPublicKey, SignatureLen,
};
use bouncycastle_rng::DefaultRNG;

/// RFC 9909 Appendix C.1.
const RFC_PUBLIC: &str = "-----BEGIN PUBLIC KEY-----
MDAwCwYJYIZIAWUDBAMUAyEAK4EJ7Hd8qk4fAkzPz5SX2ZGAUJKA9CVq8rB6+AKJ
tJQ=
-----END PUBLIC KEY-----";

/// RFC 9909 Appendix C.2.
const RFC_PRIVATE: &str = "-----BEGIN PRIVATE KEY-----
MFICAQAwCwYJYIZIAWUDBAMUBECiJjvKRYYINlIxYASVI9YhZ3+tkNUetgZ6Mn4N
HmSlASuBCex3fKpOHwJMz8+Ul9mRgFCSgPQlavKwevgCibSU
-----END PRIVATE KEY-----";

/// The key octets C.1's dump shows.
const RFC_PUBLIC_OCTETS: &str = "2B8109EC777CAA4E1F024CCFCF9497D9\
                                 9180509280F4256AF2B07AF80289B494";

fn rfc_certificate() -> Vec<u8> {
    let path = format!("{}/tests/slhdsa_data/rfc9909_c3.pem", env!("CARGO_MANIFEST_DIR"));
    let pem = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    common::pem_block(&pem, "CERTIFICATE")
}

fn spki_of(der: &[u8]) -> SubjectPublicKeyInfo<'_> {
    decode_from_slice(der, &Config::DER).unwrap()
}

fn with_null<'a>(algorithm: &AlgorithmIdentifier<'a>) -> AlgorithmIdentifier<'a> {
    AlgorithmIdentifier {
        algorithm: algorithm.algorithm.clone(),
        parameters: Some(AlgorithmParameters::Null(Null)),
    }
}

/// The public key and the private key of Appendix C are read as the same key pair and
/// written back to the octets given, and the certificate verifies under the key.
#[test]
fn rfc_9909_examples() {
    let sha2_128s = AlgorithmIdentifier::new(x509_oid::ID_SLH_DSA_SHA2_128S);
    let public_der = common::pem_block(RFC_PUBLIC, "PUBLIC KEY");
    let spki = spki_of(&public_der);
    assert_eq!(spki.algorithm, sha2_128s);
    assert_eq!(spki.subject_public_key.data(), common::hex(RFC_PUBLIC_OCTETS));
    let pk = SLHDSA_SHA2_128sPublicKey::from_spki(&spki).unwrap();
    let mut scratch = [0u8; SLHDSA_SHA2_128sPublicKey::SPKI_SCRATCH_LEN];
    let mut out = [0u8; 64];
    let written = encode_to_slice(&pk.to_spki(&mut scratch).unwrap(), &mut out).unwrap();
    assert_eq!(written, public_der);

    let private_der = common::pem_block(RFC_PRIVATE, "PRIVATE KEY");
    let info = PrivateKeyInfo::from_der(&private_der).unwrap();
    assert_eq!(info.version, 0);
    assert_eq!(info.private_key_algorithm, sha2_128s);
    assert!(info.public_key.is_none());
    let sk: SLHDSA_SHA2_128sPrivateKey = info.key().unwrap();
    assert_eq!(sk.pub_key().unwrap(), pk);
    let mut scratch = [0u8; SLHDSA_SHA2_128sPrivateKey::PRIVATE_KEY_INFO_SCRATCH_LEN];
    let mut out = [0u8; 128];
    let len = sk.to_private_key_info(&mut scratch).unwrap().encode_out(&mut out).unwrap();
    assert_eq!(out[..len], private_der);

    let der = rfc_certificate();
    let certificate = Certificate::from_der(&der).unwrap();
    assert_eq!(certificate.signature_algorithm, sha2_128s);
    assert_eq!(certificate.tbs().signature, sha2_128s);
    assert_eq!(certificate.signature_value.data().len(), SLHDSA_SHA2_128s_SIG_LEN);
    assert_eq!(certificate.public_key::<SLHDSA_SHA2_128sPublicKey>().unwrap(), pk);
    certificate.verify_signature(&SLHDSAKeyVerifierProvider::new(&pk)).unwrap();
    let any = AnyKeyVerifierProvider::from_certificate(&certificate).unwrap();
    certificate.verify_signature(&any).unwrap();

    // One bit of the signature, then one of the serial number.
    let mut bad = der.clone();
    *bad.last_mut().unwrap() ^= 0x01;
    let certificate = Certificate::from_der(&bad).unwrap();
    assert!(matches!(certificate.verify_signature(&any), Err(PKIXError::Signature(_))));
    let mut bad = der.clone();
    let serial_at = der.windows(2).position(|w| w == [0x02, 0x14]).expect("the serial");
    bad[serial_at + 3] ^= 0x01;
    let certificate = Certificate::from_der(&bad).unwrap();
    assert!(matches!(
        certificate.verify_signature(&SLHDSAKeyVerifierProvider::new(&pk)),
        Err(PKIXError::Signature(_))
    ));
}

/// What a parameter set reads, writes and refuses of keys and identifiers, over octets
/// that are a key's by their length alone: nothing is signed.
fn encodings<P, D, const PK_LEN: usize, const SK_LEN: usize, const SIG_LEN: usize>(arc: u32)
where
    P: SLHDSAParameterSet<
            PkEncoded = [u8; PK_LEN],
            SkEncoded = [u8; SK_LEN],
            SigEncoded = [u8; SIG_LEN],
            ContentDigest = D,
        > + PublicKeyLen<PK_LEN>
        + PrivateKeyLen<SK_LEN>
        + SignatureLen<SIG_LEN>,
    D: HashOneShot + HashAlgParams + AlgorithmOID,
{
    // RFC 9909 Section 3: `sigAlgs` 20 to 31.
    let algorithm = AlgorithmIdentifier::new(P::ALGORITHM);
    assert_eq!(
        P::ALGORITHM.as_bytes(),
        [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, arc as u8]
    );
    assert_eq!(SLHDSA::<P>::algorithm_identifier(), algorithm);
    assert_eq!(SLHDSA::<P>::MAX_SIGNATURE_VALUE_LEN, SIG_LEN);
    assert_eq!(
        SLHDSA::<P>::digest_algorithm_identifier().unwrap(),
        digest_identifier::<D>().unwrap()
    );
    // RFC 9814 Section 4: at least twice the tree hash's length.
    assert!(D::OUTPUT_LEN >= PK_LEN && PK_LEN == 2 * P::n);
    assert_eq!(default_signature_algorithm(&algorithm).unwrap(), algorithm);
    assert!(default_signature_algorithm(&with_null(&algorithm)).is_err());

    // The public key: its 2n octets under the identifier with no parameters.
    let octets: Vec<u8> = (0..SK_LEN).map(|i| i as u8 ^ arc as u8).collect();
    let pk = <SLHDSAPublicKey<P> as PublicKey<PK_LEN>>::from_bytes(&octets[SK_LEN / 2..]).unwrap();
    let mut scratch = vec![0u8; SLHDSAPublicKey::<P>::SPKI_SCRATCH_LEN];
    let spki = pk.to_spki(&mut scratch).unwrap();
    assert_eq!(spki.algorithm, algorithm);
    assert_eq!(spki.subject_public_key.data(), &octets[SK_LEN / 2..]);
    assert_eq!(SLHDSAPublicKey::<P>::from_spki(&spki).unwrap(), pk);
    let any = AnyKeyVerifierProvider::from_spki(&spki).unwrap();
    assert!(matches!(any.one_pass_verifier(&algorithm), Err(PKIXError::AlgorithmMismatch)));
    let mut short = vec![0u8; PK_LEN - 1];
    assert!(matches!(
        pk.to_spki(&mut short),
        Err(PKIXError::ASN1(e)) if matches!(e.kind(), ErrorKind::InsufficientSize { .. })
    ));
    let null = SubjectPublicKeyInfo {
        algorithm: with_null(&algorithm),
        subject_public_key: spki.subject_public_key.clone(),
    };
    assert_eq!(SLHDSAPublicKey::<P>::from_spki(&null), Err(PKIXError::AlgorithmMismatch));
    assert!(matches!(AnyKeyVerifierProvider::from_spki(&null), Err(PKIXError::AlgorithmMismatch)));
    for wrong in [&octets[SK_LEN / 2 + 1..], &octets[SK_LEN / 2 - 1..]] {
        let wrong = SubjectPublicKeyInfo {
            algorithm: algorithm.clone(),
            subject_public_key: BitString::new(0, wrong).unwrap(),
        };
        assert!(SLHDSAPublicKey::<P>::from_spki(&wrong).is_err());
        assert!(AnyKeyVerifierProvider::from_spki(&wrong).is_err());
    }

    // The provider serves the identifier with no parameters and a value of the
    // signature's length.
    let provider = SLHDSAKeyVerifierProvider::new(&pk);
    let value = vec![0u8; SIG_LEN + 1];
    assert!(provider.verifier(&algorithm, &value[..SIG_LEN]).is_ok());
    assert!(any.verifier(&algorithm, &value[..SIG_LEN]).is_ok());
    for value in [&value[..], &value[..SIG_LEN - 1]] {
        assert!(matches!(
            provider.verifier(&algorithm, value),
            Err(PKIXError::Signature(SignatureError::DecodingError(_)))
        ));
        assert!(matches!(
            any.verifier(&algorithm, value),
            Err(PKIXError::Signature(SignatureError::DecodingError(_)))
        ));
    }
    let other =
        if arc == 20 { x509_oid::ID_SLH_DSA_SHA2_128F } else { x509_oid::ID_SLH_DSA_SHA2_128S };
    for other in [with_null(&algorithm), AlgorithmIdentifier::new(other)] {
        assert!(matches!(
            provider.verifier(&other, &value[..SIG_LEN]),
            Err(PKIXError::AlgorithmMismatch)
        ));
        assert!(matches!(
            any.verifier(&other, &value[..SIG_LEN]),
            Err(PKIXError::AlgorithmMismatch)
        ));
    }

    // The private key: its 4n octets as the privateKey OCTET STRING's contents.
    let sk = <SLHDSAPrivateKey<P> as PrivateKey<SK_LEN>>::from_bytes(&octets).unwrap();
    let mut scratch = vec![0xA5u8; SLHDSAPrivateKey::<P>::PRIVATE_KEY_INFO_SCRATCH_LEN + 8];
    let info = sk.to_private_key_info(&mut scratch).unwrap();
    assert_eq!(info.private_key_algorithm, algorithm);
    assert_eq!(info.private_key.as_bytes(), octets);
    assert!(info.public_key.is_none());
    let mut der = vec![0u8; SK_LEN + 32];
    let len = info.encode_out(&mut der).unwrap();
    // The key's octets are the last of it, under one OCTET STRING header.
    let header: &[u8] =
        if SK_LEN < 128 { &[0x04, SK_LEN as u8] } else { &[0x04, 0x81, SK_LEN as u8] };
    assert!(der[..len].ends_with(&octets));
    assert!(der[..len - SK_LEN].ends_with(header));
    assert_eq!(der[len - SK_LEN - header.len() - 13..][..2], [0x30, 0x0B]);
    let read = PrivateKeyInfo::from_der(&der[..len]).unwrap();
    assert!(read.key::<SLHDSAPrivateKey<P>>().unwrap() == sk);
    let any_key = AnyPrivateKey::from_private_key_info(&read).unwrap();
    assert_eq!(any_key.algorithm(), algorithm);
    assert_eq!(any_key.signature_algorithm().unwrap(), algorithm);
    assert_eq!(any_key.max_signature_len(), SIG_LEN);
    assert!(!format!("{any_key:?}").is_empty());
    // In a `Box` and in a place the caller holds it is the same key.
    let boxed = AnyPrivateKey::from_private_key_info_boxed(&read).unwrap();
    assert_eq!(format!("{boxed:?}"), format!("{any_key:?}"));
    let mut place = None;
    let placed = AnyPrivateKey::from_private_key_info_out(&read, &mut place).unwrap();
    assert_eq!(format!("{placed:?}"), format!("{any_key:?}"));
    assert!(matches!(
        any_key.signer(&with_null(&algorithm), &mut DefaultRNG::default(), &mut []),
        Err(PKIXError::AlgorithmMismatch)
    ));
    assert!(matches!(
        any_key.sign_out(b"", &with_null(&algorithm), &mut DefaultRNG::default(), &mut []),
        Err(PKIXError::AlgorithmMismatch)
    ));
    // A signature buffer shorter than the signature is reported before anything is signed.
    let mut short = vec![0u8; SIG_LEN - 1];
    assert!(matches!(
        any_key.sign_out(b"", &algorithm, &mut DefaultRNG::default(), &mut short),
        Err(PKIXError::ASN1(e)) if matches!(e.kind(), ErrorKind::InsufficientSize { required } if *required == SIG_LEN)
    ));
    assert!(matches!(
        sk.to_private_key_info(&mut vec![0u8; SK_LEN - 1]),
        Err(PKIXError::ASN1(e)) if matches!(e.kind(), ErrorKind::InsufficientSize { .. })
    ));

    // The public key beside it must be the private key's.
    let with_public =
        info.clone().with_public_key(BitString::new(0, &octets[SK_LEN / 2..]).unwrap());
    assert!(with_public.key::<SLHDSAPrivateKey<P>>().unwrap() == sk);
    assert!(AnyPrivateKey::from_private_key_info(&with_public).is_ok());
    let another = info.clone().with_public_key(BitString::new(0, &octets[..SK_LEN / 2]).unwrap());
    assert!(matches!(another.key::<SLHDSAPrivateKey<P>>(), Err(PKIXError::Signature(_))));
    assert!(AnyPrivateKey::from_private_key_info(&another).is_err());
    let shorter =
        info.clone().with_public_key(BitString::new(0, &octets[SK_LEN / 2 + 1..]).unwrap());
    assert!(shorter.key::<SLHDSAPrivateKey<P>>().is_err());

    let null = PrivateKeyInfo::new(with_null(&algorithm), &octets);
    assert!(matches!(null.key::<SLHDSAPrivateKey<P>>(), Err(PKIXError::AlgorithmMismatch)));
    assert!(matches!(
        AnyPrivateKey::from_private_key_info(&null),
        Err(PKIXError::AlgorithmMismatch)
    ));
    assert!(matches!(
        AnyPrivateKey::from_private_key_info_boxed(&null),
        Err(PKIXError::AlgorithmMismatch)
    ));
    assert!(matches!(
        AnyPrivateKey::from_private_key_info_out(&null, &mut place),
        Err(PKIXError::AlgorithmMismatch)
    ));
    assert!(place.is_none());
    // RFC 9909 Section 7 has the key's octets with no wrapping, so a key in an OCTET
    // STRING of its own is one of the wrong length.
    let mut wrapped = vec![0x04, SK_LEN as u8];
    wrapped.extend_from_slice(&octets);
    for wrong in [&octets[1..], &wrapped[..]] {
        let wrong = PrivateKeyInfo::new(algorithm.clone(), wrong);
        assert!(matches!(wrong.key::<SLHDSAPrivateKey<P>>(), Err(PKIXError::Signature(_))));
        assert!(AnyPrivateKey::from_private_key_info(&wrong).is_err());
    }
    // A key whose PK.root is all zeros is no key, private or public.
    let mut rootless = octets.to_vec();
    rootless[SK_LEN / 4 * 3..].fill(0);
    let no_key = PrivateKeyInfo::new(algorithm.clone(), &rootless);
    assert!(matches!(no_key.key::<SLHDSAPrivateKey<P>>(), Err(PKIXError::Signature(_))));
    assert!(AnyPrivateKey::from_private_key_info(&no_key).is_err());
    let no_key = SubjectPublicKeyInfo {
        algorithm: algorithm.clone(),
        subject_public_key: BitString::new(0, &rootless[SK_LEN / 2..]).unwrap(),
    };
    assert!(matches!(SLHDSAPublicKey::<P>::from_spki(&no_key), Err(PKIXError::Signature(_))));
    assert!(AnyKeyVerifierProvider::from_spki(&no_key).is_err());
}

#[test]
fn every_parameter_set_reads_and_writes_its_keys() {
    encodings::<SLHDSA_SHA2_128sParams, SHA256, 32, 64, 7856>(20);
    encodings::<SLHDSA_SHA2_128fParams, SHA256, 32, 64, 17088>(21);
    encodings::<SLHDSA_SHA2_192sParams, SHA512, 48, 96, 16224>(22);
    encodings::<SLHDSA_SHA2_192fParams, SHA512, 48, 96, 35664>(23);
    encodings::<SLHDSA_SHA2_256sParams, SHA512, 64, 128, 29792>(24);
    encodings::<SLHDSA_SHA2_256fParams, SHA512, 64, 128, 49856>(25);
    encodings::<SLHDSA_SHAKE_128sParams, SHAKE128, 32, 64, 7856>(26);
    encodings::<SLHDSA_SHAKE_128fParams, SHAKE128, 32, 64, 17088>(27);
    encodings::<SLHDSA_SHAKE_192sParams, SHAKE256, 48, 96, 16224>(28);
    encodings::<SLHDSA_SHAKE_192fParams, SHAKE256, 48, 96, 35664>(29);
    encodings::<SLHDSA_SHAKE_256sParams, SHAKE256, 64, 128, 29792>(30);
    encodings::<SLHDSA_SHAKE_256fParams, SHAKE256, 64, 128, 49856>(31);
}

/// An unfilled key is not written.
#[test]
fn an_unfilled_key_is_not_written() {
    let sk = SLHDSA_SHA2_128fPrivateKey::zeroized();
    let mut scratch = [0u8; 64];
    assert!(matches!(sk.to_private_key_info(&mut scratch), Err(PKIXError::InvalidForCreation(_))));
}

fn validity() -> Validity {
    Validity::new(Time::new(2026, 1, 1, 0, 0, 0).unwrap(), Time::new(2036, 1, 1, 0, 0, 0).unwrap())
}

/// A certificate, a CRL and signed-data messages made with a new key pair, each verified
/// by the key's type and by what the certificate says of it.
fn made_here<P, D, const PK_LEN: usize, const SK_LEN: usize, const SIG_LEN: usize>()
where
    P: SLHDSAParameterSet<
            PkEncoded = [u8; PK_LEN],
            SkEncoded = [u8; SK_LEN],
            SigEncoded = [u8; SIG_LEN],
            ContentDigest = D,
        > + PublicKeyLen<PK_LEN>
        + PrivateKeyLen<SK_LEN>
        + SignatureLen<SIG_LEN>,
    D: HashOneShot + HashAlgParams + AlgorithmOID,
    SLHDSAPrivateKey<P>: KeyPairGenerator<PublicKey = SLHDSAPublicKey<P>, Error = SignatureError>
        + OneShotSigningKey<SLHDSA<P>, SIG_LEN>
        + DeterministicOneShotSigningKey<SLHDSA<P>, SIG_LEN>,
    SLHDSAPublicKey<P>: OneShotVerifyingKey<SLHDSA<P>, SIG_LEN>,
{
    let mut rng = DefaultRNG::default();
    let (pk, sk) = SLHDSAPrivateKey::<P>::generate(&mut rng).unwrap();
    let algorithm = AlgorithmIdentifier::new(P::ALGORITHM);
    let provider = SLHDSAKeyVerifierProvider::new(&pk);

    let mut name_scratch = [0u8; 64];
    let name = NameBuilder::new(&mut name_scratch).with_common_name("made here").finish().unwrap();
    let mut spki_scratch = vec![0u8; PK_LEN];
    let builder = |spki| {
        CertificateBuilder::self_signed(Int::new(&[0x01]).unwrap(), name.clone(), validity(), spki)
    };
    let mut gathered = [0u8; 512];
    let der = builder(pk.to_spki(&mut spki_scratch).unwrap())
        .sign(RandomizedOneShotKeySigner::<SLHDSA<P>, _, SIG_LEN>::new(
            &sk, &mut rng, &mut gathered,
        ))
        .unwrap();
    let certificate = Certificate::from_der(&der).unwrap();
    assert_eq!(certificate.signature_algorithm, algorithm);
    assert_eq!(certificate.signature_value.data().len(), SIG_LEN);
    assert_eq!(&gathered[..certificate.tbs_raw().len()], certificate.tbs_raw());
    certificate.verify_signature(&provider).unwrap();
    let any = AnyKeyVerifierProvider::from_certificate(&certificate).unwrap();
    certificate.verify_signature(&any).unwrap();

    // A scratch that does not hold what is signed is reported with what was needed.
    let mut short = [0u8; 16];
    let mut spki_again = vec![0u8; PK_LEN];
    let Err(PKIXError::ASN1(error)) = builder(pk.to_spki(&mut spki_again).unwrap())
        .sign(RandomizedOneShotKeySigner::<SLHDSA<P>, _, SIG_LEN>::new(&sk, &mut rng, &mut short))
    else {
        panic!("a short scratch")
    };
    let ErrorKind::InsufficientSize { required } = error.kind() else { panic!("{error:?}") };
    assert_eq!(*required, certificate.tbs_raw().len());

    // A value too short for the signature is refused before anything is signed: the RNG,
    // which fails, is not asked.
    let mut failing = bouncycastle_core_test_framework::FailingRNG;
    let mut signer =
        RandomizedOneShotKeySigner::<SLHDSA<P>, _, SIG_LEN>::new(&sk, &mut failing, &mut gathered);
    signer.do_update(b"message");
    let Err(PKIXError::ASN1(error)) = signer.do_final_out(&mut vec![0u8; SIG_LEN - 1]) else {
        panic!("a short value")
    };
    assert_eq!(*error.kind(), ErrorKind::InsufficientSize { required: SIG_LEN });
    let mut signer = OneShotKeySigner::<SLHDSA<P>, _, SIG_LEN>::new(&sk, &mut gathered);
    signer.do_update(b"message");
    let Err(PKIXError::ASN1(error)) = signer.do_final_out(&mut vec![0u8; SIG_LEN - 1]) else {
        panic!("a short value")
    };
    assert_eq!(*error.kind(), ErrorKind::InsufficientSize { required: SIG_LEN });

    // A CRL, signed with the deterministic variant and gathered in a `Vec`.
    let mut grown = Vec::new();
    let crl = CRLBuilder::new(name.clone(), Time::new(2026, 12, 1, 0, 0, 0).unwrap())
        .sign(OneShotKeySigner::<SLHDSA<P>, _, SIG_LEN>::new_vec_backed(&sk, &mut grown))
        .unwrap();
    let crl = CertificateList::from_der(&crl).unwrap();
    assert_eq!(crl.signature_algorithm, algorithm);
    assert_eq!(grown, crl.tbs_raw());
    crl.verify_signature(&provider).unwrap();
    crl.verify_signature(&any).unwrap();
    let signature = sk.sign_deterministic(crl.tbs_raw(), &[]).unwrap();
    assert_eq!(crl.signature_value.data(), signature);

    // Signed data: the digest is the parameter set's, and the attributes are what is
    // signed. The key is read from its PrivateKeyInfo, and its signer gathers too.
    let mut key_scratch = vec![0u8; SK_LEN];
    let key_info = sk.to_private_key_info(&mut key_scratch).unwrap();
    let any_key = AnyPrivateKey::from_private_key_info(&key_info).unwrap();
    let content = b"signed with a hash-based signature";
    let sid = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(&[0x5D; 20]));
    let mut scratch = vec![0u8; 2 * SIG_LEN + 2048];
    let mut signed = SignedDataBuilder::<1>::new_bounded(content, &mut scratch);
    signed.add_signer(&sid, any_key.signer(&algorithm, &mut rng, &mut gathered).unwrap()).unwrap();
    let mut out = vec![0u8; 2 * SIG_LEN + 2048];
    let len = signed.finish_out(&mut out).unwrap();
    let message = ContentInfo::from_ber(&out[..len], &mut []).unwrap().signed_data().unwrap();
    let signer = message.signers().next().unwrap().unwrap();
    assert_eq!(signer.digest_algorithm, digest_identifier::<D>().unwrap());
    assert!(signer.digest_algorithm.parameters.is_none());
    assert_eq!(signer.signature_algorithm, algorithm);
    assert_eq!(signer.signature.as_bytes().len(), SIG_LEN);
    let attributes = signer.signed_attrs.as_ref().unwrap();
    assert_eq!(attributes.message_digest().unwrap().as_bytes().len(), D::OUTPUT_LEN);
    message.verify_signer(&signer, &provider).unwrap();
    message.verify_signer(&signer, &any).unwrap();
    signer.verify::<D, _>(&oid::ID_DATA, content, &provider).unwrap();

    let mut bad = out[..len].to_vec();
    *bad.last_mut().unwrap() ^= 0x01;
    let message = ContentInfo::from_ber(&bad, &mut []).unwrap().signed_data().unwrap();
    let signer = message.signers().next().unwrap().unwrap();
    assert!(matches!(message.verify_signer(&signer, &any), Err(CMSError::Signature(_))));
    assert!(matches!(message.verify_signer(&signer, &provider), Err(CMSError::Signature(_))));

    // The key as a handle signs what it is given whole, into the buffer it is given.
    let mut value = vec![0u8; SIG_LEN];
    assert_eq!(any_key.sign_out(content, &algorithm, &mut rng, &mut value).unwrap(), SIG_LEN);
    pk.verify(content, &[], &value).unwrap();
}

#[test]
fn certificates_crls_and_signed_data_made_here() {
    made_here::<SLHDSA_SHA2_128fParams, SHA256, 32, 64, 17088>();
    made_here::<SLHDSA_SHAKE_128fParams, SHAKE128, 32, 64, 17088>();
    made_here::<SLHDSA_SHA2_192fParams, SHA512, 48, 96, 35664>();
    made_here::<SLHDSA_SHAKE_256fParams, SHAKE256, 64, 128, 49856>();
}

/// A signed-data message over `content` whose one signer is `sk` with `H` as its digest.
fn signed_with_digest<H, P, const SIG_LEN: usize>(
    sk: &SLHDSAPrivateKey<P>,
    content: &[u8],
) -> Vec<u8>
where
    H: HashOneShot + HashAlgParams + AlgorithmOID,
    P: SLHDSAParameterSet + SignatureLen<SIG_LEN>,
    SLHDSAPrivateKey<P>: DeterministicOneShotSigningKey<SLHDSA<P>, SIG_LEN>,
{
    let sid = SignerIdentifier::SubjectKeyIdentifier(OctetString::new(&[0x5D; 20]));
    let (mut scratch, mut gathered) = (vec![0u8; 2 * SIG_LEN + 2048], [0u8; 512]);
    let mut signed = SignedDataBuilder::<1>::new_bounded(content, &mut scratch);
    let signer = OneShotKeySigner::<SLHDSA<P>, _, SIG_LEN>::new(sk, &mut gathered);
    signed.add_signer(&sid, WithDigest::<H, _>::new(signer)).unwrap();
    let mut out = vec![0u8; 2 * SIG_LEN + 2048];
    let len = signed.finish_out(&mut out).unwrap();
    out.truncate(len);
    out
}

/// RFC 9814 Section 4: the digest is the parameter set's to a provider over the key's
/// type, and one "at least twice the size of the hash function used in the SLH-DSA tree"
/// to a provider over whatever key a certificate holds.
#[test]
fn the_content_digest_a_signer_may_name() {
    let mut rng = DefaultRNG::default();
    let content = b"digested before it is signed";
    let verify = |message: &[u8],
                  provider: &dyn Fn(
        &bouncycastle_pkix::cms::SignedData<'_>,
        &bouncycastle_pkix::cms::SignerInfo<'_>,
    ) -> Result<(), CMSError>| {
        let message = ContentInfo::from_ber(message, &mut []).unwrap().signed_data().unwrap();
        let signer = message.signers().next().unwrap().unwrap();
        provider(&message, &signer)
    };

    // A 128-bit set: SHA-256 is its own, and the longer digests serve by the rule.
    let (pk, sk) = SLHDSA_SHA2_128fPrivateKey::generate(&mut rng).unwrap();
    let typed = SLHDSAKeyVerifierProvider::new(&pk);
    let mut spki_scratch = [0u8; 32];
    let any = AnyKeyVerifierProvider::from_spki(&pk.to_spki(&mut spki_scratch).unwrap()).unwrap();
    let sha512 = signed_with_digest::<SHA512, _, SLHDSA_SHA2_128f_SIG_LEN>(&sk, content);
    assert_eq!(
        verify(&sha512, &|m, s| m.verify_signer(s, &typed)),
        Err(CMSError::DigestAlgorithmMismatch)
    );
    verify(&sha512, &|m, s| m.verify_signer(s, &any)).unwrap();
    verify(&sha512, &|m, s| {
        m.verify_signer(s, &WithDigest::<SHA512, _>::new(SLHDSAKeyVerifierProvider::new(&pk)))
    })
    .unwrap();
    let shake128 = signed_with_digest::<SHAKE128, _, SLHDSA_SHA2_128f_SIG_LEN>(&sk, content);
    assert_eq!(
        verify(&shake128, &|m, s| m.verify_signer(s, &typed)),
        Err(CMSError::DigestAlgorithmMismatch)
    );
    verify(&shake128, &|m, s| m.verify_signer(s, &any)).unwrap();

    // RFC 8702 Section 3.1: SHAKE's identifier is without parameters, so with NULL it is
    // not a digest's.
    let message = ContentInfo::from_ber(&shake128, &mut []).unwrap().signed_data().unwrap();
    let signer = message.signers().next().unwrap().unwrap();
    let mut null_parameters = signer.clone();
    null_parameters.digest_algorithm = with_null(&signer.digest_algorithm);
    assert_eq!(
        message.verify_signer(&null_parameters, &any),
        Err(CMSError::DigestAlgorithmMismatch)
    );

    // A 256-bit set: SHA-512 is its own, and neither SHA-256 nor SHA-384 is long enough.
    let (pk, sk) =
        bouncycastle_pqc::slhdsa::SLHDSA_SHA2_256fPrivateKey::generate(&mut rng).unwrap();
    let typed = SLHDSAKeyVerifierProvider::new(&pk);
    let mut spki_scratch = [0u8; 64];
    let any = AnyKeyVerifierProvider::from_spki(&pk.to_spki(&mut spki_scratch).unwrap()).unwrap();
    let sha384 = signed_with_digest::<SHA384, _, 49856>(&sk, content);
    assert_eq!(
        verify(&sha384, &|m, s| m.verify_signer(s, &typed)),
        Err(CMSError::DigestAlgorithmMismatch)
    );
    assert_eq!(
        verify(&sha384, &|m, s| m.verify_signer(s, &any)),
        Err(CMSError::DigestAlgorithmMismatch)
    );
    let shake256 = signed_with_digest::<SHAKE256, _, 49856>(&sk, content);
    assert_eq!(
        verify(&shake256, &|m, s| m.verify_signer(s, &typed)),
        Err(CMSError::DigestAlgorithmMismatch)
    );
    verify(&shake256, &|m, s| m.verify_signer(s, &any)).unwrap();
}

/// The deterministic signer over RFC 9909 C.2's key, an 's' set: the provider verifies
/// what the key's own one-shot wrote, taken in pieces.
#[test]
fn a_small_parameter_set_signs_and_verifies() {
    let private_der = common::pem_block(RFC_PRIVATE, "PRIVATE KEY");
    let sk: SLHDSA_SHA2_128sPrivateKey =
        PrivateKeyInfo::from_der(&private_der).unwrap().key().unwrap();
    let pk = sk.pub_key().unwrap();
    let mut gathered = [0u8; 64];
    let mut signer =
        OneShotKeySigner::<SLHDSA_SHA2_128s, _, SLHDSA_SHA2_128s_SIG_LEN>::new(&sk, &mut gathered);
    assert_eq!(signer.max_signature_value_len(), SLHDSA_SHA2_128s_SIG_LEN);
    signer.do_update(b"in two ");
    signer.do_update(b"pieces");
    let algorithm = signer.algorithm_identifier();
    let mut value = vec![0u8; SLHDSA_SHA2_128s_SIG_LEN];
    assert_eq!(signer.do_final_out(&mut value).unwrap(), SLHDSA_SHA2_128s_SIG_LEN);
    assert_eq!(value, sk.sign_deterministic(b"in two pieces", &[]).unwrap());

    let provider = SLHDSAKeyVerifierProvider::new(&pk);
    let mut verifier = provider.verifier(&algorithm, &value).unwrap();
    verifier.do_update(b"in two");
    verifier.do_update(b" pieces");
    verifier.do_verify_final().unwrap();
    let mut verifier = provider.verifier(&algorithm, &value).unwrap();
    verifier.do_update(b"in two pieces.");
    assert!(matches!(verifier.do_verify_final(), Err(PKIXError::Signature(_))));
}

/// RFC 9814 Section 4: "The digestAlgorithm does not have any significance when signed
/// attributes are absent", and a signer may "always use the SHA-256 algorithm identifier"
/// then: a signer built here over the content, naming SHA-256 under a parameter set whose
/// digest with signed attributes is SHAKE128.
#[test]
fn without_signed_attributes_a_signer_names_any_digest() {
    const CONTENT: &[u8] = b"SLH-DSA over the content";
    type Key = SLHDSAPrivateKey<SLHDSA_SHAKE_128fParams>;
    let (pk, sk) = Key::generate(&mut DefaultRNG::default()).unwrap();
    let signature = sk.sign_deterministic(CONTENT, &[]).unwrap();
    let oid_tlv = |contents: &[u8]| common::tlv(0x06, contents);
    let set = |contents: &[u8]| common::tlv(0x31, contents);
    let cn = common::seq(&[&oid_tlv(&[0x55, 0x04, 0x03]), &common::tlv(0x0C, b"CA")]);
    let sid = common::seq(&[&common::seq(&[&set(&cn)]), &common::tlv(0x02, &[0x07])]);
    let sha256 = common::seq(&[&oid_tlv(&SHA256::OID_DER[2..])]);
    let signer = common::seq(&[
        &common::tlv(0x02, &[1]),
        &sid,
        &sha256,
        &common::seq(&[&oid_tlv(x509_oid::ID_SLH_DSA_SHAKE_128F.as_bytes())]),
        &common::tlv(0x04, &signature),
    ]);
    let encap = common::seq(&[
        &oid_tlv(oid::ID_DATA.as_bytes()),
        &common::tlv(0xA0, &common::tlv(0x04, CONTENT)),
    ]);
    let signed = common::seq(&[&common::tlv(0x02, &[1]), &set(&sha256), &encap, &set(&signer)]);
    let der = common::seq(&[&oid_tlv(oid::ID_SIGNED_DATA.as_bytes()), &common::tlv(0xA0, &signed)]);

    let signed = ContentInfo::from_ber(&der, &mut []).unwrap().signed_data().unwrap();
    let signer = signed.signers().next().unwrap().unwrap();
    assert!(signer.signed_attrs.is_none());
    signed.verify_signer(&signer, &SLHDSAKeyVerifierProvider::new(&pk)).unwrap();
}
