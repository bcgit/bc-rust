//! Composite ML-DSA keys in certificates and private keys (RFC 10073): Appendix E's keys read
//! through every reader here and written back to the octets given, at Appendix A's sizes; what
//! the SubjectPublicKeyInfo and PrivateKeyInfo readers refuse; and what the readers of each
//! traditional component's Section 4 encoding take and refuse, DER being what Section 4 writes
//! ("All ASN.1 objects SHALL be encoded using DER on serialization").
//!
//! The vectors are bc-test-data's `pqc/crypto/composite/rfc10073_testvectors.json`, Appendix E's.
//! A test whose data is not found fails.
#![cfg(feature = "mldsa_composite")]

#[path = "cms_common/mod.rs"]
mod common;

use bouncycastle_core::errors::SignatureError;
use bouncycastle_core::traits::{PrivateKey, PublicKey};
use bouncycastle_core_test_framework::test_data_loaders::{Value, bc_test_data_json};
use bouncycastle_hybrid::mldsa_composite::*;
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{BitString, ErrorKind, Null, encode_to_slice};
use bouncycastle_pkix::operator::algorithms::CompositeMLDSAAlgorithm;
use bouncycastle_pkix::pkcs::PrivateKeyInfo;
use bouncycastle_pkix::pkcs::algorithms::{
    ExportablePrivateKey, mldsa_composite_private_key_from, mldsa_composite_private_key_out,
};
use bouncycastle_pkix::x509::algorithms::{
    SubjectPublicKey, mldsa_composite_public_key_from, mldsa_composite_public_key_out,
};
use bouncycastle_pkix::x509::{
    AlgorithmIdentifier, AlgorithmParameters, Certificate, SubjectPublicKeyInfo, oid,
};

/// pkix's binding of an algorithm and its keys' two lengths, on which the readers and writers
/// of both keys are bound.
trait Composite<const PK_LEN: usize, const SK_LEN: usize>:
    CompositeMLDSAAlgorithm<PublicKeyBytes = [u8; PK_LEN], PrivateKeyBytes = [u8; SK_LEN]>
    + CompositePublicKeyLen<PK_LEN>
    + CompositePrivateKeyLen<SK_LEN>
{
}

impl<A, const PK_LEN: usize, const SK_LEN: usize> Composite<PK_LEN, SK_LEN> for A where
    A: CompositeMLDSAAlgorithm<PublicKeyBytes = [u8; PK_LEN], PrivateKeyBytes = [u8; SK_LEN]>
        + CompositePublicKeyLen<PK_LEN>
        + CompositePrivateKeyLen<SK_LEN>
{
}

/// RFC 10073 Appendix E's vectors: one per algorithm, the three ML-DSA ones and the 18
/// composites.
fn vectors() -> Value {
    let vectors = bc_test_data_json("pqc/crypto/composite", "rfc10073_testvectors.json");
    let tests = vectors["tests"].as_array().expect("a tests array");
    assert_eq!(tests.len(), 21, "rfc10073_testvectors.json: expected 21 vectors");
    vectors
}

/// The vector of `A`.
fn case<A: CompositeMLDSA>(vectors: &Value) -> &Value {
    let tc_id = format!("id-{}", A::ALG_NAME);
    let tests = vectors["tests"].as_array().expect("a tests array");
    let case = tests.iter().find(|case| case["tcId"] == tc_id.as_str());
    case.unwrap_or_else(|| panic!("no vector for {tc_id}"))
}

fn b64(value: &Value, field: &str) -> Vec<u8> {
    let text = value[field].as_str().unwrap_or_else(|| panic!("no {field}"));
    bouncycastle_core::base64::decode(text).unwrap_or_else(|e| panic!("{field}: {e:?}"))
}

/// The serializations of `A`'s Appendix E public key and private key.
fn vector_keys<A: CompositeMLDSA>() -> (Vec<u8>, Vec<u8>) {
    let vectors = vectors();
    let case = case::<A>(&vectors);
    (b64(case, "pk"), b64(case, "sk"))
}

/// Section 4.1's serialization of `pk`.
fn serialized_pk<A, const PK_LEN: usize>(pk: &CompositeMLDSAPublicKey<A>) -> Vec<u8>
where
    A: CompositeMLDSAAlgorithm<PublicKeyBytes = [u8; PK_LEN]> + CompositePublicKeyLen<PK_LEN>,
{
    let mut out = vec![0u8; CompositeMLDSAPublicKey::<A>::SPKI_SCRATCH_LEN];
    let len = mldsa_composite_public_key_out::<A, PK_LEN>(pk, &mut out).unwrap();
    out.truncate(len);
    out
}

/// Section 4.2's serialization of `sk`.
fn serialized_sk<A, const PK_LEN: usize, const SK_LEN: usize>(
    sk: &CompositeMLDSAPrivateKey<A>,
) -> Vec<u8>
where
    A: Composite<PK_LEN, SK_LEN>,
{
    let mut scratch = vec![0u8; CompositeMLDSAPrivateKey::<A>::PRIVATE_KEY_INFO_SCRATCH_LEN];
    mldsa_composite_private_key_out::<A, SK_LEN>(sk, &mut scratch).unwrap().to_vec()
}

fn with_null<'a>(algorithm: &AlgorithmIdentifier<'a>) -> AlgorithmIdentifier<'a> {
    AlgorithmIdentifier {
        algorithm: algorithm.algorithm.clone(),
        parameters: Some(AlgorithmParameters::Null(Null)),
    }
}

/// Appendix A's largest public key, private key and signature of an algorithm (Table 6).
struct Sizes {
    pk: usize,
    sk: usize,
    sig: usize,
}

/// `A`'s Appendix E keys, read through every reader here and written back to the octets the
/// vector gives, at Appendix A's sizes, and what the SubjectPublicKeyInfo and PrivateKeyInfo
/// readers refuse of them.
fn keys<A, const PK_LEN: usize, const SK_LEN: usize>(vectors: &Value, sizes: Sizes)
where
    A: Composite<PK_LEN, SK_LEN>,
{
    let name = A::ALG_NAME;
    let case = case::<A>(vectors);
    let (pk_bytes, sk_bytes) = (b64(case, "pk"), b64(case, "sk"));

    // Section 4.1's and Section 4.2's serializations.
    let pk = mldsa_composite_public_key_from::<A, PK_LEN>(&pk_bytes)
        .unwrap_or_else(|e| panic!("{name}: the public key: {e:?}"));
    assert_eq!(serialized_pk::<A, PK_LEN>(&pk), pk_bytes, "{name}: the public key");
    let sk = mldsa_composite_private_key_from::<A, SK_LEN>(&sk_bytes)
        .unwrap_or_else(|e| panic!("{name}: the private key: {e:?}"));
    assert_eq!(sk.pub_key().unwrap(), pk, "{name}: the private key's public key");
    assert_eq!(serialized_sk::<A, PK_LEN, SK_LEN>(&sk), sk_bytes, "{name}: the private key");

    // Appendix A. Its RSA sizes are for e = 65537, the vectors' exponent, and are not maxima
    // here, where an exponent has up to eight octets, six more than 65537's three in its
    // INTEGER; its ECDSA signature sizes are for the longest r and s.
    let rsa = name.contains("RSA");
    assert_eq!(pk_bytes.len(), sizes.pk, "{name}");
    let spki_scratch_len = CompositeMLDSAPublicKey::<A>::SPKI_SCRATCH_LEN;
    if rsa {
        assert!(spki_scratch_len == sizes.pk + 6 && sk_bytes.len() <= sizes.sk, "{name}");
    } else {
        assert_eq!((spki_scratch_len, sk_bytes.len()), (sizes.pk, sizes.sk), "{name}");
        // The private key's scratch holds the serialization, at most its bound, and the key's
        // own encoding. An ECDSA key's bound is for brainpool's nine-octet curve identifier,
        // which P-256's is one octet under and P-384's and P-521's four.
        let scratch_len = CompositeMLDSAPrivateKey::<A>::PRIVATE_KEY_INFO_SCRATCH_LEN;
        assert!(scratch_len - SK_LEN - sizes.sk <= 4, "{name}: {scratch_len}");
    }
    assert_eq!(A::SIG_MAX_LEN, sizes.sig, "{name}");
    for field in ["s", "sWithContext"] {
        let sig = b64(case, field);
        if name.contains("ECDSA") {
            assert!(sig.len() <= sizes.sig, "{name}: {field}");
        } else {
            assert_eq!(sig.len(), sizes.sig, "{name}: {field}");
        }
    }

    // Section 5.1: the vector certificate's SubjectPublicKeyInfo, written back octet for octet.
    let algorithm = AlgorithmIdentifier::new(A::ALGORITHM);
    let x5c = b64(case, "x5c");
    let certificate = Certificate::from_der(&x5c).unwrap_or_else(|e| panic!("{name}: {e:?}"));
    let spki = certificate.subject_public_key_info();
    assert_eq!(spki.algorithm, algorithm, "{name}");
    assert_eq!(spki.subject_public_key.data(), pk_bytes, "{name}");
    assert_eq!(certificate.public_key::<CompositeMLDSAPublicKey<A>>().unwrap(), pk, "{name}");
    let mut scratch = vec![0u8; spki_scratch_len];
    let mut der = vec![0u8; spki_scratch_len + 32];
    let written = encode_to_slice(&pk.to_spki(&mut scratch).unwrap(), &mut der).unwrap();
    assert!(x5c.windows(written.len()).any(|w| w == written), "{name}: the SubjectPublicKeyInfo");

    // Its refusals: the identifier with NULL parameters ("The parameters field ... MUST be
    // absent", RFC 10082 Section 2) or another algorithm's, a key BIT STRING with unused bits,
    // and a scratch shorter than the key's serialization.
    let other = if A::ALGORITHM == oid::ID_MLDSA44_RSA2048_PSS_SHA256 {
        oid::ID_MLDSA44_RSA2048_PKCS15_SHA256
    } else {
        oid::ID_MLDSA44_RSA2048_PSS_SHA256
    };
    for wrong in [with_null(&algorithm), AlgorithmIdentifier::new(other.clone())] {
        let spki = SubjectPublicKeyInfo {
            algorithm: wrong,
            subject_public_key: BitString::new(0, &pk_bytes).unwrap(),
        };
        let read = CompositeMLDSAPublicKey::<A>::from_spki(&spki);
        assert_eq!(read, Err(PKIXError::AlgorithmMismatch), "{name}");
    }
    let unused_bits = SubjectPublicKeyInfo {
        algorithm: algorithm.clone(),
        subject_public_key: BitString::new(1, &pk_bytes).unwrap(),
    };
    assert!(CompositeMLDSAPublicKey::<A>::from_spki(&unused_bits).is_err(), "{name}");
    assert!(matches!(
        pk.to_spki(&mut vec![0u8; pk_bytes.len() - 1]),
        Err(PKIXError::ASN1(e)) if matches!(e.kind(), ErrorKind::InsufficientSize { .. })
    ));
    // The shortfall names the length that always takes the key.
    let short =
        mldsa_composite_public_key_out::<A, PK_LEN>(&pk, &mut vec![0u8; pk_bytes.len() - 1]);
    let required = ErrorKind::InsufficientSize { required: spki_scratch_len };
    assert!(
        matches!(&short, Err(PKIXError::ASN1(e)) if e.kind() == &required),
        "{name}: {short:?}"
    );

    // Section 5.3: the vector's PrivateKeyInfo, written back octet for octet, with "its
    // parameters field ... absent" and no public key.
    let pkcs8 = b64(case, "sk_pkcs8");
    let info = PrivateKeyInfo::from_der(&pkcs8).unwrap_or_else(|e| panic!("{name}: {e:?}"));
    assert_eq!((info.version, &info.private_key_algorithm), (0, &algorithm), "{name}");
    assert_eq!(info.private_key.as_bytes(), sk_bytes, "{name}");
    assert!(info.public_key.is_none(), "{name}");
    assert!(info.key::<CompositeMLDSAPrivateKey<A>>().unwrap() == sk, "{name}");
    let scratch_len = CompositeMLDSAPrivateKey::<A>::PRIVATE_KEY_INFO_SCRATCH_LEN;
    let mut scratch = vec![0xA5u8; scratch_len];
    let mut der = vec![0u8; pkcs8.len() + 16];
    let len = sk.to_private_key_info(&mut scratch).unwrap().encode_out(&mut der).unwrap();
    assert_eq!(der[..len], pkcs8, "{name}: the PrivateKeyInfo");

    // The scratch holds the serialization and nothing after it: the key's own encoding and the
    // traditional writer's working copies are cleared.
    let mut scratch = vec![0xA5u8; scratch_len];
    let len = mldsa_composite_private_key_out::<A, SK_LEN>(&sk, &mut scratch).unwrap().len();
    assert!(scratch[len..].iter().all(|&b| b == 0), "{name}: the scratch after the key");

    // "If the publicKey field is present, it MUST be a composite public key as per Section
    // 4.1", and here the private key's.
    let with_public = info.clone().with_public_key(BitString::new(0, &pk_bytes).unwrap());
    assert!(with_public.key::<CompositeMLDSAPrivateKey<A>>().unwrap() == sk, "{name}");
    let mut other_pk = pk_bytes.clone();
    other_pk[0] ^= 1;
    let another = info.clone().with_public_key(BitString::new(0, &other_pk).unwrap());
    assert_eq!(
        another.key::<CompositeMLDSAPrivateKey<A>>(),
        Err(PKIXError::Signature(SignatureError::DecodingError(
            "the public key is not the private key's"
        ))),
        "{name}"
    );
    let unused_bits = info.clone().with_public_key(BitString::new(1, &pk_bytes).unwrap());
    assert!(unused_bits.key::<CompositeMLDSAPrivateKey<A>>().is_err(), "{name}");

    // The identifier with NULL parameters or another algorithm's, a scratch one octet short,
    // and a key never filled, which leaves the scratch zeroized.
    for wrong in [with_null(&algorithm), AlgorithmIdentifier::new(other)] {
        let read = PrivateKeyInfo::new(wrong, &sk_bytes).key::<CompositeMLDSAPrivateKey<A>>();
        assert_eq!(read, Err(PKIXError::AlgorithmMismatch), "{name}");
    }
    assert!(matches!(
        sk.to_private_key_info(&mut vec![0u8; scratch_len - 1]),
        Err(PKIXError::ASN1(e)) if matches!(e.kind(), ErrorKind::InsufficientSize { .. })
    ));
    let mut scratch = vec![0xA5u8; scratch_len];
    assert!(matches!(
        CompositeMLDSAPrivateKey::<A>::zeroized().to_private_key_info(&mut scratch),
        Err(PKIXError::InvalidForCreation(_))
    ));
    assert!(scratch.iter().all(|&b| b == 0), "{name}: the scratch of an unfilled key");
}

/// Every composite of Appendix E, at Appendix A's sizes.
#[test]
fn rfc_10073_appendix_e_and_appendix_a() {
    let v = &vectors();
    let s = |pk, sk, sig| Sizes { pk, sk, sig };
    keys::<
        MLDSA44_RSA2048_PSS_SHA256,
        { MLDSA44_RSA2048_PSS_SHA256::PK_LEN },
        { MLDSA44_RSA2048_PSS_SHA256::SK_LEN },
    >(v, s(1582, 1226, 2676));
    keys::<
        MLDSA44_RSA2048_PKCS15_SHA256,
        { MLDSA44_RSA2048_PKCS15_SHA256::PK_LEN },
        { MLDSA44_RSA2048_PKCS15_SHA256::SK_LEN },
    >(v, s(1582, 1226, 2676));
    keys::<
        MLDSA44_Ed25519_SHA512,
        { MLDSA44_Ed25519_SHA512::PK_LEN },
        { MLDSA44_Ed25519_SHA512::SK_LEN },
    >(v, s(1344, 64, 2484));
    keys::<
        MLDSA44_ECDSA_P256_SHA256,
        { MLDSA44_ECDSA_P256_SHA256::PK_LEN },
        { MLDSA44_ECDSA_P256_SHA256::SK_LEN },
    >(v, s(1377, 83, 2492));
    keys::<
        MLDSA65_RSA3072_PSS_SHA512,
        { MLDSA65_RSA3072_PSS_SHA512::PK_LEN },
        { MLDSA65_RSA3072_PSS_SHA512::SK_LEN },
    >(v, s(2350, 1802, 3693));
    keys::<
        MLDSA65_RSA3072_PKCS15_SHA512,
        { MLDSA65_RSA3072_PKCS15_SHA512::PK_LEN },
        { MLDSA65_RSA3072_PKCS15_SHA512::SK_LEN },
    >(v, s(2350, 1802, 3693));
    keys::<
        MLDSA65_RSA4096_PSS_SHA512,
        { MLDSA65_RSA4096_PSS_SHA512::PK_LEN },
        { MLDSA65_RSA4096_PSS_SHA512::SK_LEN },
    >(v, s(2478, 2383, 3821));
    keys::<
        MLDSA65_RSA4096_PKCS15_SHA512,
        { MLDSA65_RSA4096_PKCS15_SHA512::PK_LEN },
        { MLDSA65_RSA4096_PKCS15_SHA512::SK_LEN },
    >(v, s(2478, 2383, 3821));
    keys::<
        MLDSA65_ECDSA_P256_SHA512,
        { MLDSA65_ECDSA_P256_SHA512::PK_LEN },
        { MLDSA65_ECDSA_P256_SHA512::SK_LEN },
    >(v, s(2017, 83, 3381));
    keys::<
        MLDSA65_ECDSA_P384_SHA512,
        { MLDSA65_ECDSA_P384_SHA512::PK_LEN },
        { MLDSA65_ECDSA_P384_SHA512::SK_LEN },
    >(v, s(2049, 96, 3413));
    keys::<
        MLDSA65_ECDSA_brainpoolP256r1_SHA512,
        { MLDSA65_ECDSA_brainpoolP256r1_SHA512::PK_LEN },
        { MLDSA65_ECDSA_brainpoolP256r1_SHA512::SK_LEN },
    >(v, s(2017, 84, 3381));
    keys::<
        MLDSA65_Ed25519_SHA512,
        { MLDSA65_Ed25519_SHA512::PK_LEN },
        { MLDSA65_Ed25519_SHA512::SK_LEN },
    >(v, s(1984, 64, 3373));
    keys::<
        MLDSA87_ECDSA_P384_SHA512,
        { MLDSA87_ECDSA_P384_SHA512::PK_LEN },
        { MLDSA87_ECDSA_P384_SHA512::SK_LEN },
    >(v, s(2689, 96, 4731));
    keys::<
        MLDSA87_ECDSA_brainpoolP384r1_SHA512,
        { MLDSA87_ECDSA_brainpoolP384r1_SHA512::PK_LEN },
        { MLDSA87_ECDSA_brainpoolP384r1_SHA512::SK_LEN },
    >(v, s(2689, 100, 4731));
    keys::<
        MLDSA87_Ed448_SHAKE256,
        { MLDSA87_Ed448_SHAKE256::PK_LEN },
        { MLDSA87_Ed448_SHAKE256::SK_LEN },
    >(v, s(2649, 89, 4741));
    keys::<
        MLDSA87_RSA3072_PSS_SHA512,
        { MLDSA87_RSA3072_PSS_SHA512::PK_LEN },
        { MLDSA87_RSA3072_PSS_SHA512::SK_LEN },
    >(v, s(2990, 1802, 5011));
    keys::<
        MLDSA87_RSA4096_PSS_SHA512,
        { MLDSA87_RSA4096_PSS_SHA512::PK_LEN },
        { MLDSA87_RSA4096_PSS_SHA512::SK_LEN },
    >(v, s(3118, 2383, 5139));
    keys::<
        MLDSA87_ECDSA_P521_SHA512,
        { MLDSA87_ECDSA_P521_SHA512::PK_LEN },
        { MLDSA87_ECDSA_P521_SHA512::SK_LEN },
    >(v, s(2725, 114, 4766));
}

/// The elements of the SEQUENCE `der`, each as its whole TLV.
fn elements(der: &[u8]) -> Vec<Vec<u8>> {
    let (tag, mut contents, rest) = common::split(der);
    assert_eq!((tag, rest.len()), (0x30, 0), "one SEQUENCE");
    let mut out = Vec::new();
    while !contents.is_empty() {
        let (_, _, after) = common::split(contents);
        out.push(contents[..contents.len() - after.len()].to_vec());
        contents = after;
    }
    out
}

fn sequence(elements: &[Vec<u8>]) -> Vec<u8> {
    common::tlv(0x30, &elements.concat())
}

/// A non-negative INTEGER of the big-endian `value`, minimal.
fn integer(value: &[u8]) -> Vec<u8> {
    let zeros = value.iter().take_while(|&&b| b == 0).count().min(value.len() - 1);
    let mut content = value[zeros..].to_vec();
    if content[0] & 0x80 != 0 {
        content.insert(0, 0);
    }
    common::tlv(0x02, &content)
}

/// The magnitude of an INTEGER TLV.
fn magnitude(integer: &[u8]) -> Vec<u8> {
    let (_, content, _) = common::split(integer);
    if content.len() > 1 && content[0] == 0 { content[1..].to_vec() } else { content.to_vec() }
}

/// `a + b`, big-endian magnitudes, one byte longer than the longer of them.
fn add_be(a: &[u8], b: &[u8]) -> Vec<u8> {
    let len = a.len().max(b.len()) + 1;
    let byte = |x: &[u8], i: usize| if i < x.len() { u16::from(x[x.len() - 1 - i]) } else { 0 };
    let mut out = vec![0u8; len];
    let mut carry = 0;
    for i in 0..len {
        let sum = byte(a, i) + byte(b, i) + carry;
        out[len - 1 - i] = sum as u8;
        carry = sum >> 8;
    }
    out
}

/// `a - b`, big-endian magnitudes, `a >= b`, at the length of `a`.
fn sub_be(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out = a.to_vec();
    let mut borrow = 0;
    for i in 0..a.len() {
        let subtrahend = if i < b.len() { i16::from(b[b.len() - 1 - i]) } else { 0 };
        let difference = i16::from(a[a.len() - 1 - i]) - subtrahend - borrow;
        borrow = i16::from(difference < 0);
        out[a.len() - 1 - i] = difference.rem_euclid(256) as u8;
    }
    assert_eq!(borrow, 0, "a < b");
    out
}

/// `a / 2`, big-endian.
fn half_be(a: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; a.len()];
    let mut carry = 0;
    for (o, &x) in out.iter_mut().zip(a) {
        *o = (x >> 1) | (carry << 7);
        carry = x & 1;
    }
    out
}

#[allow(clippy::upper_case_acronyms)] // named for its traditional component, as RFC 8017 spells it
type RSA = MLDSA44_RSA2048_PSS_SHA256;
const RSA_PK_LEN: usize = RSA::PK_LEN;
const RSA_SK_LEN: usize = RSA::SK_LEN;

/// Section 4's `RSAPrivateKey`, "version 0 and 'otherPrimeInfos' absent" (RFC 8017 Appendix
/// A.1.2), in the MLDSA44-RSA2048-PSS-SHA256 vector's private key.
#[test]
fn rsa_private_key() {
    let (_, sk_bytes) = vector_keys::<RSA>();
    let seed = &sk_bytes[..32];
    let read =
        |trad: &[u8]| mldsa_composite_private_key_from::<RSA, RSA_SK_LEN>(&[seed, trad].concat());
    let sk = read(&sk_bytes[32..]).unwrap();
    let fields = elements(&sk_bytes[32..]);
    assert_eq!(fields.len(), 9, "version, n, e, d, p, q, dP, dQ, qInv");
    assert_eq!(fields[0], [0x02, 0x01, 0x00]);
    let decodes = |fields: &[Vec<u8>]| read(&sequence(fields));
    assert!(decodes(&fields).unwrap() == sk);
    // The same ML-DSA seed beside another RSA key, the PKCS #1 v1.5 vector's, is another key.
    let (_, other) = vector_keys::<MLDSA44_RSA2048_PKCS15_SHA256>();
    assert_ne!(other[32..], sk_bytes[32..]);
    assert!(read(&other[32..]).unwrap() != sk);

    // Version 1 is the multi-prime form, and otherPrimeInfos may not follow version 0 either.
    let mut v1 = fields.clone();
    v1[0] = vec![0x02, 0x01, 0x01];
    assert!(decodes(&v1).is_err());
    let mut ten = fields.clone();
    ten.push(sequence(&[]));
    assert!(decodes(&ten).is_err());
    assert!(decodes(&fields[..8]).is_err());

    // The modulus must be p * q, and the components must belong together.
    let mut n = magnitude(&fields[1]);
    *n.last_mut().unwrap() ^= 0x02;
    let mut wrong_n = fields.clone();
    wrong_n[1] = integer(&n);
    assert!(decodes(&wrong_n).is_err());
    let mut d_p = magnitude(&fields[6]);
    *d_p.last_mut().unwrap() ^= 0x01;
    let mut wrong_d_p = fields.clone();
    wrong_d_p[6] = integer(&d_p);
    assert!(decodes(&wrong_d_p).is_err());
    let mut wrong_e = fields.clone();
    wrong_e[2] = integer(&[0x01, 0x00, 0x03]);
    assert!(decodes(&wrong_e).is_err());

    // privateExponent must be one of the key's (RFC 8017 Section 3.2), and is not kept: the key
    // is written with the inverse of e modulo LCM(p - 1, q - 1), the vector's d, as the octet
    // for octet round trip of the vectors shows. That LCM divides phi / 2, p - 1 and q - 1 being
    // even, so d + phi / 2 is another private exponent, still below n.
    let [n, d, p, q] = [1, 3, 4, 5].map(|i| magnitude(&fields[i]));
    let phi = add_be(&sub_be(&sub_be(&n, &p), &q), &[1]);
    let mut other_d = fields.clone();
    other_d[3] = integer(&add_be(&d, &half_be(&phi)));
    let decoded = decodes(&other_d).unwrap();
    assert!(decoded == sk, "the same key, whichever d it carries");
    assert_eq!(serialized_sk::<RSA, RSA_PK_LEN, RSA_SK_LEN>(&decoded), sk_bytes);
    let mut d_plus_1 = d.clone();
    *d_plus_1.last_mut().unwrap() ^= 0x01;
    let wider = [&[0x01][..], &[0u8; 256]].concat();
    for wrong in [d_plus_1, vec![0], add_be(&d, &phi), wider] {
        let mut wrong_d = fields.clone();
        wrong_d[3] = integer(&wrong);
        assert_eq!(
            decodes(&wrong_d),
            Err(PKIXError::Signature(SignatureError::DecodingError(
                "the private exponent is not the private key's"
            )))
        );
    }

    // Not DER: an INTEGER with a redundant leading zero, a negative INTEGER, a long-form length
    // for a short value, an indefinite length, a SET.
    let mut padded = fields.clone();
    let (_, p_content, _) = common::split(&fields[4]);
    padded[4] = common::tlv(0x02, &[&[0u8][..], p_content].concat());
    let mut negative = fields.clone();
    negative[0] = vec![0x02, 0x01, 0xFF];
    let mut long_form = fields.clone();
    long_form[0] = vec![0x02, 0x81, 0x01, 0x00];
    for fields in [padded, negative, long_form] {
        assert!(matches!(decodes(&fields), Err(PKIXError::ASN1(_))));
    }
    let indefinite = [&[0x30, 0x80][..], &fields.concat(), &[0x00, 0x00]].concat();
    let mut set = sequence(&fields);
    set[0] = 0x31;
    for trad in [indefinite, set] {
        assert!(matches!(read(&trad), Err(PKIXError::ASN1(_))));
    }
}

/// Section 4's `RSAPublicKey` (RFC 8017 Appendix A.1.1), in the MLDSA44-RSA2048-PSS-SHA256
/// vector's public key.
#[test]
fn rsa_public_key() {
    let (pk_bytes, _) = vector_keys::<RSA>();
    let read = |bytes: &[u8]| mldsa_composite_public_key_from::<RSA, RSA_PK_LEN>(bytes);
    let pk = read(&pk_bytes).unwrap();
    let (mldsa, trad) = pk_bytes.split_at(RSA::MLDSA_PK_LEN);
    let fields = elements(trad);
    assert_eq!(fields.len(), 2, "n, e");
    assert_eq!(fields[1], [0x02, 0x03, 0x01, 0x00, 0x01], "e = 65537");
    let with = |fields: &[Vec<u8>]| [mldsa, &sequence(fields)].concat();

    // Another exponent is another key, read and written back as it is, the widest at the
    // SubjectPublicKeyInfo's scratch length.
    for e in [vec![0x03], vec![0x80, 0, 0, 0, 0, 0, 0, 0x01]] {
        let mut other = fields.clone();
        other[1] = integer(&e);
        let bytes = with(&other);
        let decoded = read(&bytes).unwrap();
        assert_eq!(serialized_pk::<RSA, RSA_PK_LEN>(&decoded), bytes);
        assert!(decoded != pk);
        if e.len() == 8 {
            assert_eq!(bytes.len(), CompositeMLDSAPublicKey::<RSA>::SPKI_SCRATCH_LEN);
        }
    }
    // So is another ML-DSA key beside the same RSA key.
    let mut other_mldsa = pk_bytes.clone();
    other_mldsa[0] ^= 1;
    assert!(read(&other_mldsa).unwrap() != pk);

    // An even exponent, a modulus of the wrong size, a third element.
    let mut even = fields.clone();
    even[1] = integer(&[0x01, 0x00, 0x02]);
    let mut short = fields.clone();
    short[0] = integer(&magnitude(&fields[0])[1..]);
    let mut three = fields.clone();
    three.push(integer(&[1]));
    for fields in [even, short, three] {
        assert!(read(&with(&fields)).is_err());
    }
    // Not DER: a modulus with a redundant leading zero, a SET.
    let mut padded = fields.clone();
    let (_, n_content, _) = common::split(&fields[0]);
    padded[0] = common::tlv(0x02, &[&[0u8][..], n_content].concat());
    assert!(matches!(read(&with(&padded)), Err(PKIXError::ASN1(_))));
    let mut set = sequence(&fields);
    set[0] = 0x31;
    assert!(matches!(read(&[mldsa, &set].concat()), Err(PKIXError::ASN1(_))));
}

#[allow(clippy::upper_case_acronyms)] // named for its traditional component
type EC = MLDSA65_ECDSA_P256_SHA512;
const EC_PK_LEN: usize = EC::PK_LEN;
const EC_SK_LEN: usize = EC::SK_LEN;

/// Section 4's `ECPrivateKey` (RFC 5915 Section 3), "with the 'NamedCurve' parameter set to the
/// OID of the curve, but without the 'publicKey' field", in the MLDSA65-ECDSA-P256-SHA512
/// vector's private key.
#[test]
fn ec_private_key() {
    let (pk_bytes, sk_bytes) = vector_keys::<EC>();
    let seed = &sk_bytes[..32];
    let read =
        |trad: &[u8]| mldsa_composite_private_key_from::<EC, EC_SK_LEN>(&[seed, trad].concat());
    let sk = read(&sk_bytes[32..]).unwrap();
    let fields = elements(&sk_bytes[32..]);
    assert_eq!(fields.len(), 3, "version, privateKey, parameters; no publicKey");
    assert_eq!(fields[0], [0x02, 0x01, 0x01]);
    let p256 = [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
    assert_eq!(fields[2], common::tlv(0xA0, &p256));
    let decodes = |fields: &[Vec<u8>]| read(&sequence(fields));
    let public_key = |unused_bits: u8, point: &[u8]| {
        common::tlv(0xA1, &common::tlv(0x03, &[&[unused_bits][..], point].concat()))
    };

    // RFC 5915's two optional fields: without parameters the key is still this curve's, and is
    // written with them; with a publicKey, it must be this key's.
    let decoded = decodes(&fields[..2]).unwrap();
    assert!(decoded == sk);
    assert_eq!(serialized_sk::<EC, EC_PK_LEN, EC_SK_LEN>(&decoded), sk_bytes);
    let point = &pk_bytes[EC::MLDSA_PK_LEN..];
    let mut with_public = fields.clone();
    with_public.push(public_key(0, point));
    assert!(decodes(&with_public).unwrap() == sk);
    let without_params = vec![fields[0].clone(), fields[1].clone(), public_key(0, point)];
    assert!(decodes(&without_params).unwrap() == sk);

    // The publicKey is RFC 5480 Section 2.2's ECPoint (RFC 5915 Section 3), which may also be
    // the compressed form, so the key's point compressed is the key's too; the hybrid form "MUST
    // NOT be used". Another key's point (the MLDSA44-ECDSA-P256-SHA256 vector's), the hybrid
    // form, a BIT STRING with unused bits, and the fields out of order are refused.
    let compressed = [&[0x02 | (point[64] & 1)][..], &point[1..33]].concat();
    let mut with_compressed = fields.clone();
    with_compressed.push(public_key(0, &compressed));
    assert!(decodes(&with_compressed).unwrap() == sk);
    let (other_pk, _) = vector_keys::<MLDSA44_ECDSA_P256_SHA256>();
    let other_point = &other_pk[MLDSA44_ECDSA_P256_SHA256::MLDSA_PK_LEN..];
    assert_ne!(other_point, point);
    let hybrid = [&[0x06 | (point[64] & 1)][..], &point[1..]].concat();
    for public in [public_key(0, other_point), public_key(0, &hybrid), public_key(1, point)] {
        let mut wrong = fields.clone();
        wrong.push(public);
        assert!(decodes(&wrong).is_err());
    }
    let swapped =
        vec![fields[0].clone(), fields[1].clone(), public_key(0, point), fields[2].clone()];
    assert!(decodes(&swapped).is_err());

    // Another curve's OID; another version; a scalar of the wrong width, zero, or past the
    // order; an element after the publicKey's place.
    let mut p384 = fields.clone();
    p384[2] = common::tlv(0xA0, &[0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22]);
    assert_eq!(decodes(&p384), Err(PKIXError::AlgorithmMismatch));
    let mut v2 = fields.clone();
    v2[0] = vec![0x02, 0x01, 0x02];
    assert!(decodes(&v2).is_err());
    let (_, d, _) = common::split(&fields[1]);
    for scalar in [d[1..].to_vec(), [&[0u8][..], d].concat(), vec![0u8; 32], vec![0xFFu8; 32]] {
        let mut bad = fields.clone();
        bad[1] = common::tlv(0x04, &scalar);
        assert!(decodes(&bad).is_err(), "{} bytes", scalar.len());
    }
    let mut trailing = fields.clone();
    trailing.push(common::tlv(0x05, &[]));
    assert!(decodes(&trailing).is_err());

    // A scalar below 2^248 keeps its leading zero: the privateKey is "an octet string of
    // length ceiling (log2(n)/8)" (RFC 5915 Section 3).
    let mut raw = <CompositeMLDSAPrivateKey<EC> as PrivateKey<EC_SK_LEN>>::encode(&sk);
    raw[32] = 0;
    let small = <CompositeMLDSAPrivateKey<EC> as PrivateKey<EC_SK_LEN>>::from_bytes(&raw).unwrap();
    let serialized = serialized_sk::<EC, EC_PK_LEN, EC_SK_LEN>(&small);
    let serialized_fields = elements(&serialized[32..]);
    let (_, scalar, _) = common::split(&serialized_fields[1]);
    assert_eq!(scalar, &raw[32..]);
    assert!(mldsa_composite_private_key_from::<EC, EC_SK_LEN>(&serialized).unwrap() == small);
}

/// Section 4's ECDSA public key: "The public key MUST be encoded as an uncompressed X9.62
/// [X9.62_2005], including the leading byte 0x04", in the MLDSA65-ECDSA-P256-SHA512 vector's
/// public key. No other form of the point is read.
#[test]
fn ec_public_key() {
    let (pk_bytes, _) = vector_keys::<EC>();
    let read = |bytes: &[u8]| mldsa_composite_public_key_from::<EC, EC_PK_LEN>(bytes);
    let pk = read(&pk_bytes).unwrap();
    // The serialization is the key's own encoding.
    assert_eq!(<CompositeMLDSAPublicKey<EC> as PublicKey<EC_PK_LEN>>::encode(&pk), pk_bytes[..]);
    let (mldsa, point) = pk_bytes.split_at(EC::MLDSA_PK_LEN);
    assert_eq!((point.len(), point[0]), (65, 0x04));
    let with = |trad: &[u8]| read(&[mldsa, trad].concat());

    let not_uncompressed = Err(PKIXError::Signature(SignatureError::DecodingError(
        "an ECDSA component's public key is the uncompressed point (RFC 10073 Section 4)",
    )));
    let compressed = [&[0x02 | (point[64] & 1)][..], &point[1..33]].concat();
    let hybrid = [&[0x06 | (point[64] & 1)][..], &point[1..]].concat();
    for (form, trad) in [("compressed", compressed), ("hybrid", hybrid), ("infinity", vec![0])] {
        assert_eq!(with(&trad), not_uncompressed, "{form}");
    }
    // A point off the curve, one octet short, one octet long.
    let mut off_curve = point.to_vec();
    off_curve[64] ^= 1;
    for trad in [off_curve, point[..64].to_vec(), [point, &[0]].concat()] {
        assert!(with(&trad).is_err());
    }
}

/// An EdDSA component's keys are RFC 8032's in both encodings, so a composite's serializations
/// are its keys' own encodings, and a component of another length is refused.
fn eddsa<A, const PK_LEN: usize, const SK_LEN: usize>()
where
    A: Composite<PK_LEN, SK_LEN>,
{
    let (pk_bytes, sk_bytes) = vector_keys::<A>();
    let pk = mldsa_composite_public_key_from::<A, PK_LEN>(&pk_bytes).unwrap();
    let sk = mldsa_composite_private_key_from::<A, SK_LEN>(&sk_bytes).unwrap();
    assert_eq!(<CompositeMLDSAPublicKey<A> as PublicKey<PK_LEN>>::encode(&pk), pk_bytes[..]);
    assert_eq!(<CompositeMLDSAPrivateKey<A> as PrivateKey<SK_LEN>>::encode(&sk), sk_bytes[..]);
    let wrong_length = || {
        PKIXError::Signature(SignatureError::DecodingError(
            "an EdDSA component's key is not its length",
        ))
    };
    let long_pk = [&pk_bytes[..], &[0]].concat();
    for bytes in [&pk_bytes[..PK_LEN - 1], &long_pk] {
        let read = mldsa_composite_public_key_from::<A, PK_LEN>(bytes);
        assert_eq!(read, Err(wrong_length()), "{}", A::ALG_NAME);
    }
    let long_sk = [&sk_bytes[..], &[0]].concat();
    for bytes in [&sk_bytes[..SK_LEN - 1], &long_sk] {
        let read = mldsa_composite_private_key_from::<A, SK_LEN>(bytes);
        assert_eq!(read, Err(wrong_length()), "{}", A::ALG_NAME);
    }
}

#[test]
fn eddsa_keys() {
    eddsa::<
        MLDSA44_Ed25519_SHA512,
        { MLDSA44_Ed25519_SHA512::PK_LEN },
        { MLDSA44_Ed25519_SHA512::SK_LEN },
    >();
    eddsa::<
        MLDSA65_Ed25519_SHA512,
        { MLDSA65_Ed25519_SHA512::PK_LEN },
        { MLDSA65_Ed25519_SHA512::SK_LEN },
    >();
    eddsa::<
        MLDSA87_Ed448_SHAKE256,
        { MLDSA87_Ed448_SHAKE256::PK_LEN },
        { MLDSA87_Ed448_SHAKE256::SK_LEN },
    >();
}

/// A seed whose octets cancel is a key like any other: the writer refuses only the all-zero
/// seed of a key that was never filled.
#[test]
fn a_seed_whose_octets_cancel() {
    type A = MLDSA44_Ed25519_SHA512;
    // An EdDSA pairing's serialization is its own encoding: the seed, then the EdDSA key.
    let (_, mut sk_bytes) = vector_keys::<A>();
    let (first, second) = sk_bytes[..32].split_at_mut(16);
    second.copy_from_slice(first);
    assert_eq!(sk_bytes[..32].iter().fold(0, |acc, &b| acc ^ b), 0);
    let sk = CompositeMLDSAPrivateKey::<A>::from_bytes(&sk_bytes).unwrap();
    assert_eq!(serialized_sk::<A, { A::PK_LEN }, { A::SK_LEN }>(&sk), sk_bytes);
}

/// A PSS and a PKCS #1 v1.5 key of one modulus size serialize the same `RSAPrivateKey` and
/// `RSAPublicKey`, in scratches of the same lengths.
#[test]
fn rsa_paddings_take_the_same_scratch() {
    macro_rules! same {
        ($pss:ty, $pkcs15:ty) => {
            assert_eq!(
                CompositeMLDSAPrivateKey::<$pss>::PRIVATE_KEY_INFO_SCRATCH_LEN,
                CompositeMLDSAPrivateKey::<$pkcs15>::PRIVATE_KEY_INFO_SCRATCH_LEN,
            );
            assert_eq!(
                CompositeMLDSAPublicKey::<$pss>::SPKI_SCRATCH_LEN,
                CompositeMLDSAPublicKey::<$pkcs15>::SPKI_SCRATCH_LEN,
            );
        };
    }
    same!(MLDSA44_RSA2048_PSS_SHA256, MLDSA44_RSA2048_PKCS15_SHA256);
    same!(MLDSA65_RSA3072_PSS_SHA512, MLDSA65_RSA3072_PKCS15_SHA512);
    same!(MLDSA65_RSA4096_PSS_SHA512, MLDSA65_RSA4096_PKCS15_SHA512);
}
