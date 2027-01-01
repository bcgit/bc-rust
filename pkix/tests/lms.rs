//! LMS and HSS signatures in certificates, CRLs, certification requests and CMS (RFC 9802, RFC
//! 9708): RFC 9802's example, what bc-java signed (bc-test-data's `pkix/lms`, which says how it
//! was made; the library does not sign), and what is refused. RFC 9708 has no example.
#![cfg(feature = "lms")]

use bouncycastle_core::errors::SignatureError;
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{BitString, ErrorKind, Null, OID};
use bouncycastle_pkix::operator::lms::{HSSKeyVerifier, HSSKeyVerifierProvider};
use bouncycastle_pkix::operator::{
    AnyKeyVerifierProvider, ContentVerifier, ContentVerifierProvider, MAX_DIGEST_LEN,
    OnePassVerifierProvider, oid as digest_oid,
};
use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
use bouncycastle_pkix::x509::oid::{ID_ALG_HSS_LMS_HASHSIG, ID_ML_DSA_44, ID_SLH_DSA_SHA2_128S};
use bouncycastle_pkix::x509::{
    AlgorithmIdentifier, AlgorithmParameters, Certificate, SubjectPublicKeyInfo,
};
use bouncycastle_pqc::lms::{HSSPublicKey, LMSHash};

mod lms_common;
#[path = "x509_common/mod.rs"]
mod x509_common;

use x509_common::{bc_test_data, bc_test_data_bytes, pem_block};

const HSS: AlgorithmIdentifier<'static> = AlgorithmIdentifier::new(ID_ALG_HSS_LMS_HASHSIG);

fn with_null(algorithm: OID<'static>) -> AlgorithmIdentifier<'static> {
    AlgorithmIdentifier { algorithm, parameters: Some(AlgorithmParameters::Null(Null)) }
}

/// RFC 9802 Appendix A's certificate.
fn rfc_certificate() -> Vec<u8> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/lms_data/rfc9802_appendix_a.pem");
    let pem = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"));
    pem_block(&pem, "CERTIFICATE")
}

fn spki<'a>(algorithm: AlgorithmIdentifier<'a>, key: &'a [u8]) -> SubjectPublicKeyInfo<'a> {
    SubjectPublicKeyInfo { algorithm, subject_public_key: BitString::new(0, key).unwrap() }
}

#[test]
fn rfc_9802_example() {
    let der = rfc_certificate();
    let certificate = Certificate::from_der(&der).unwrap();
    assert_eq!(certificate.signature_algorithm, HSS);
    assert_eq!(certificate.subject_public_key_info().algorithm, HSS);
    let pk: HSSPublicKey = certificate.public_key().unwrap();
    // "00:00:00:01:00:00:00:05:00:00:00:04": one level, LMS_SHA256_M32_H5, LMOTS_SHA256_N32_W8.
    assert_eq!((pk.levels(), pk.hash()), (1, LMSHash::SHA256));
    assert_eq!(pk.lms_public_key().lms_parameters().name(), "LMS_SHA256_M32_H5");
    assert_eq!(pk.lms_public_key().lmots_parameters().name(), "LMOTS_SHA256_N32_W8");
    certificate.verify_signature(&HSSKeyVerifierProvider::new(&pk)).unwrap();
    let any = AnyKeyVerifierProvider::from_certificate(&certificate).unwrap();
    certificate.verify_signature(&any).unwrap();

    // A bit of the signature, then of the serial number.
    let mut bad = der.clone();
    *bad.last_mut().unwrap() ^= 0x01;
    let serial = der.windows(4).position(|w| w == [0xE8, 0x91, 0xD6, 0x06]).unwrap();
    let mut other = der.clone();
    other[serial + 1] ^= 0x01;
    for bad in [&bad, &other] {
        let certificate = Certificate::from_der(bad).unwrap();
        assert!(matches!(
            certificate.verify_signature(&any),
            Err(PKIXError::Signature(SignatureError::SignatureVerificationFailed))
        ));
    }
}

#[test]
fn signed_by_bc_java() {
    let directory = bc_test_data("pkix/lms");
    let files = std::fs::read_dir(&directory)
        .unwrap_or_else(|e| panic!("{}: {e}", directory.display()))
        .filter(|entry| {
            let path = entry.as_ref().unwrap().path();
            path.extension().is_some_and(|e| ["crt", "crl", "p7s", "p10"].iter().any(|x| e == *x))
        })
        .count();
    assert_eq!(files, 42);
    lms_common::check(&|name| bc_test_data_bytes(&format!("pkix/lms/{name}")));
}

/// The key of RFC 9802's example, changed a piece at a time.
#[test]
fn keys_refused() {
    let der = rfc_certificate();
    let certificate = Certificate::from_der(&der).unwrap();
    let key = certificate.subject_public_key_info().subject_public_key.data();
    assert_eq!(key.len(), 60);
    let read = |spki: &SubjectPublicKeyInfo<'_>| {
        // Both ways of reading a key refuse it alike.
        let typed = HSSPublicKey::from_spki(spki).map(|_| ());
        let any = AnyKeyVerifierProvider::from_spki(spki).map(|_| ());
        assert_eq!(typed, any);
        typed
    };
    assert_eq!(read(&spki(HSS, key)), Ok(()));
    assert_eq!(
        read(&spki(with_null(ID_ALG_HSS_LMS_HASHSIG), key)),
        Err(PKIXError::AlgorithmMismatch)
    );

    let changed = |at: usize, value: u8| {
        let mut key = key.to_vec();
        key[at] = value;
        key
    };
    let long = [key, &[0]].concat();
    let wrapped = [&[0x04, 60], key].concat();
    for (what, key) in [
        ("empty", &key[..0]),
        ("one octet short", &key[..59]),
        ("one octet long", &long),
        ("the LMS key without L", &key[4..]),
        ("in an OCTET STRING", &wrapped),
        ("no levels", &changed(3, 0)),
        ("nine levels", &changed(3, 9)),
        // SP 800-208 Section 4 has the LMS typecodes 5 to 24 and the LM-OTS ones 1 to 16.
        ("a reserved LMS typecode", &changed(7, 0)),
        ("an LMS typecode past the last", &changed(7, 25)),
        ("a reserved LM-OTS typecode", &changed(11, 0)),
        ("an LM-OTS typecode past the last", &changed(11, 17)),
        // LMOTS_SHAKE_N32_W8 under LMS_SHA256_M32_H5.
        ("two hash functions", &changed(11, 12)),
        // LMOTS_SHA256_N24_W8, whose SHA-256/192 is not SHA-256.
        ("a hash function and its truncation", &changed(11, 8)),
    ] {
        assert!(matches!(read(&spki(HSS, key)), Err(PKIXError::Signature(_))), "{what}");
    }
    // A key whose last bit is clear, then with that bit unused.
    let even = changed(59, key[59] & 0xFE);
    assert_eq!(read(&spki(HSS, &even)), Ok(()));
    let unused = SubjectPublicKeyInfo {
        algorithm: HSS,
        subject_public_key: BitString::new(1, &even).unwrap(),
    };
    assert_eq!(
        read(&unused),
        Err(PKIXError::Signature(SignatureError::DecodingError(
            "the key BIT STRING has unused bits"
        )))
    );

    // Under another algorithm's identifier it is not an HSS key, nor one of that algorithm.
    for other in [ID_ML_DSA_44, ID_SLH_DSA_SHA2_128S] {
        let spki = spki(AlgorithmIdentifier::new(other), key);
        assert_eq!(HSSPublicKey::from_spki(&spki), Err(PKIXError::AlgorithmMismatch));
        assert!(AnyKeyVerifierProvider::from_spki(&spki).is_err());
    }

    // A scratch one octet short of the key.
    let pk: HSSPublicKey = certificate.public_key().unwrap();
    assert!(matches!(
        pk.to_spki(&mut [0u8; 59]),
        Err(PKIXError::ASN1(e)) if *e.kind() == ErrorKind::InsufficientSize { required: 60 }
    ));
}

/// The signature of RFC 9802's example, changed a piece at a time, and its algorithm.
#[test]
fn signatures_refused() {
    let der = rfc_certificate();
    let certificate = Certificate::from_der(&der).unwrap();
    let (signed, value) = (certificate.tbs_raw(), certificate.signature_value.data());
    let pk: HSSPublicKey = certificate.public_key().unwrap();
    let typed = HSSKeyVerifierProvider::new(&pk);
    let any = AnyKeyVerifierProvider::from_certificate(&certificate).unwrap();
    let verify = |algorithm: &AlgorithmIdentifier<'_>, value: &[u8]| {
        fn of<P: ContentVerifierProvider>(
            provider: &P,
            algorithm: &AlgorithmIdentifier<'_>,
            value: &[u8],
            signed: &[u8],
        ) -> Result<(), PKIXError> {
            let mut verifier = provider.verifier(algorithm, value)?;
            for piece in signed.chunks(50) {
                verifier.do_update(piece);
            }
            verifier.do_verify_final()
        }
        let typed = of(&typed, algorithm, value, signed);
        assert_eq!(typed, of(&any, algorithm, value, signed));
        typed
    };
    assert_eq!(verify(&HSS, value), Ok(()));
    for algorithm in [
        with_null(ID_ALG_HSS_LMS_HASHSIG),
        AlgorithmIdentifier::new(ID_ML_DSA_44),
        AlgorithmIdentifier::new(ID_SLH_DSA_SHA2_128S),
    ] {
        assert_eq!(verify(&algorithm, value), Err(PKIXError::AlgorithmMismatch));
    }

    let changed = |at: usize, with: u8| {
        let mut value = value.to_vec();
        value[at] = with;
        value
    };
    // The signature is Nspk, q, the LM-OTS typecode, C (32 octets), y (34 of them), and after
    // it the LMS typecode and the path.
    let lms_typecode = 4 + 4 + 4 + 32 + 34 * 32;
    let long = [value, &[0]].concat();
    for (what, value) in [
        ("empty", &value[..0]),
        ("one octet short", &value[..value.len() - 1]),
        ("one octet long", &long),
        ("without Nspk", &value[4..]),
        ("another number of levels", &changed(3, 1)),
        ("a leaf outside the tree", &changed(7, 32)),
        ("another LM-OTS typecode", &changed(11, 3)),
        ("another LMS typecode", &changed(lms_typecode + 3, 6)),
    ] {
        assert!(
            matches!(
                verify(&HSS, value),
                Err(PKIXError::Signature(SignatureError::DecodingError(_)))
            ),
            "{what}"
        );
    }
    for (what, at) in [("C", 12), ("y", 44), ("the path", lms_typecode + 4)] {
        assert_eq!(
            verify(&HSS, &changed(at, value[at] ^ 1)),
            Err(PKIXError::Signature(SignatureError::SignatureVerificationFailed)),
            "{what}"
        );
    }

    // There is no verifier of a value that comes after what is signed.
    assert!(matches!(any.one_pass_verifier(&HSS), Err(PKIXError::AlgorithmMismatch)));
}

/// SP 800-208 Section 4 has one hash function for the trees of every level, and SHA-256/192 is
/// another than SHA-256: a signature of two levels over SHA-256, its second tree's key made one
/// over SHA-256/192, is refused for that and not for the signature over the key.
#[test]
fn a_second_tree_over_the_truncated_hash_is_refused() {
    let der = bc_test_data_bytes("pkix/lms/sha256-l2.crt");
    let certificate = Certificate::from_der(&der).unwrap();
    let pk: HSSPublicKey = certificate.public_key().unwrap();
    assert_eq!((pk.levels(), pk.hash()), (2, LMSHash::SHA256));
    // Nspk, then the first tree's signature: q, the LM-OTS typecode, C, y, the LMS typecode and
    // the path. The second tree's key is its two typecodes, I (16 octets) and T[1].
    let at = 4 + 4 + 4 + 32 + 34 * 32 + 4 + 5 * 32;
    let mut value = certificate.signature_value.data().to_vec();
    // LMS_SHA256_M32_H5 and LMOTS_SHA256_N32_W8, and what they become, LMS_SHA256_M24_H5 and
    // LMOTS_SHA256_N24_W8, whose T[1] is 8 octets shorter.
    assert_eq!(value[at..at + 8], [0, 0, 0, 5, 0, 0, 0, 4]);
    value[at..at + 8].copy_from_slice(&[0, 0, 0, 10, 0, 0, 0, 8]);
    value.drain(at + 48..at + 56);
    let verifier = |value: &[u8]| {
        let provider = HSSKeyVerifierProvider::new(&pk);
        provider.verifier(&HSS, value).map(|_| ())
    };
    assert_eq!(verifier(certificate.signature_value.data()), Ok(()));
    assert_eq!(
        verifier(&value),
        Err(PKIXError::Signature(SignatureError::DecodingError(
            "HSS signature: a tree's hash function is not that of the tree at level 0"
        )))
    );
}

/// The size in the module's Memory Usage section.
#[test]
#[cfg(target_pointer_width = "64")]
fn verifier_size() {
    assert_eq!(size_of::<HSSKeyVerifier<'_>>(), 528);
}

/// RFC 9708 Section 5: the digest of the content is under the tree's hash function.
#[test]
fn content_digests() {
    for (name, hash, _, _) in lms_common::FAMILIES {
        let der = bc_test_data_bytes(&format!("pkix/lms/{name}-l1.crt"));
        let certificate = Certificate::from_der(&der).unwrap();
        let pk: HSSPublicKey = certificate.public_key().unwrap();
        let any = AnyKeyVerifierProvider::from_certificate(&certificate).unwrap();
        let digest = |algorithm: &AlgorithmIdentifier<'_>| {
            let (mut typed, mut by_any) = ([0u8; MAX_DIGEST_LEN], [0u8; MAX_DIGEST_LEN]);
            let len =
                HSSKeyVerifierProvider::new(&pk).content_digest_out(algorithm, b"abc", &mut typed);
            assert_eq!(any.content_digest_out(algorithm, b"abc", &mut by_any), len);
            assert_eq!(typed, by_any);
            len
        };
        let shake = matches!(hash, LMSHash::SHAKE256_256 | LMSHash::SHAKE256_192);
        let when =
            |serves: bool, len: usize| serves.then_some(len).ok_or(PKIXError::AlgorithmMismatch);
        // "PARAMS TYPE NULL ARE preferredAbsent" for SHA-256, and none for SHAKE256.
        assert_eq!(digest(&AlgorithmIdentifier::new(digest_oid::ID_SHA256)), when(!shake, 32));
        assert_eq!(digest(&with_null(digest_oid::ID_SHA256)), when(!shake, 32));
        assert_eq!(digest(&AlgorithmIdentifier::new(digest_oid::ID_SHAKE256)), when(shake, 64));
        assert_eq!(digest(&with_null(digest_oid::ID_SHAKE256)), when(false, 0));
        for other in [
            digest_oid::ID_SHA384,
            digest_oid::ID_SHA512,
            digest_oid::ID_SHAKE128,
            digest_oid::ID_SHAKE256_LEN,
        ] {
            assert_eq!(digest(&AlgorithmIdentifier::new(other)), when(false, 0));
        }
    }
}
