//! The confirmation of a certificate (RFC 9810 Section 5.3.18, RFC 9483 Section 4.1.1): its hash,
//! under the rule of its signature algorithm or named in `hashAlg`, and what a CA accepts.

use super::ber_common::ber_around;
use super::cmp_bc_java::{bc_java, from_hex, to_hex};
use super::cmp_common::{Contents, fail_info, in_der_and_ber, key_pair, null_dn};

use bouncycastle_core::traits::HashOneShot;
use bouncycastle_digest::sha1::SHA1;
use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384, SHA512};
use bouncycastle_digest::sha3::{SHA3_256, SHA3_384, SHAKE128, SHAKE256};
use bouncycastle_digest::sm3::SM3;
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{Any, Int, Null, OID, OctetString, SequenceOf, encode_to_vec, oid};
use bouncycastle_pkix::cmp::lightweight::{cert_hash, cert_status};
use bouncycastle_pkix::cmp::{
    CMPError, CertStatus, PKIBody, PKIFailureInfo, PKIHeader, PKIMessageBuilder, PKIStatus,
    PKIStatusInfo, Pvno,
};
use bouncycastle_pkix::operator::oid::{
    ID_SHA1, ID_SHA224, ID_SHA256, ID_SHA384, ID_SHA512, ID_SHAKE128, ID_SHAKE256, ID_SHAKE256_LEN,
    ID_SM3,
};
use bouncycastle_pkix::x509::oid::{
    ECDSA_WITH_SHA224, ECDSA_WITH_SHA256, ECDSA_WITH_SHA384, ECDSA_WITH_SHA512,
    ID_ALG_HSS_LMS_HASHSIG, ID_ED448, ID_ED25519, ID_RSASSA_PSS, ID_RSASSA_PSS_SHAKE128,
    ID_RSASSA_PSS_SHAKE256, SHA1_WITH_RSA_ENCRYPTION, SHA224_WITH_RSA_ENCRYPTION,
    SHA256_WITH_RSA_ENCRYPTION, SHA384_WITH_RSA_ENCRYPTION, SHA512_WITH_RSA_ENCRYPTION,
    SM2_WITH_SM3,
};
use bouncycastle_pkix::x509::{AlgorithmIdentifier, AlgorithmParameters, Certificate};

fn issued() -> Vec<u8> {
    let (key, _) = key_pair();
    Contents { key_identifier: Some(&[1, 2]), ..Contents::new("client", "CA") }
        .sign_key(&key, &key_pair().1)
}

/// `certificate` with another signature algorithm, whose signature nobody looks at here.
fn signed_under(certificate: &[u8], algorithm: AlgorithmIdentifier<'_>) -> Vec<u8> {
    let mut certificate = Certificate::from_der(certificate).unwrap();
    certificate.tbs_certificate.value.signature = algorithm.clone();
    certificate.signature_algorithm = algorithm;
    certificate.encode().unwrap()
}

/// `RSASSA-PSS-params` over `hash`, or with every DEFAULT.
fn pss_params(hash: Option<&OID<'_>>) -> Vec<u8> {
    let Some(hash) = hash else { return vec![0x30, 0] };
    let hash = encode_to_vec(&AlgorithmIdentifier::new(hash.clone())).unwrap();
    let salt = [0xA2, 3, 2, 1, 32];
    let len = |len: usize| u8::try_from(len).unwrap();
    let hash = [&[0xA0, len(hash.len())], &hash[..]].concat();
    [&[0x30, len(hash.len() + salt.len())], &hash[..], &salt].concat()
}

fn pss(params: &[u8]) -> AlgorithmIdentifier<'_> {
    AlgorithmIdentifier {
        algorithm: ID_RSASSA_PSS,
        parameters: Some(AlgorithmParameters::Unknown(Any::from_der(params).unwrap())),
    }
}

/// Each signature algorithm's hash, over the whole certificate, and no `hashAlg`.
#[test]
fn the_hash_of_each_signature_algorithm() {
    let issued = issued();
    let check = |algorithm: AlgorithmIdentifier<'_>, hash: fn(&[u8]) -> Vec<u8>| {
        let der = signed_under(&issued, algorithm.clone());
        let certificate = Certificate::from_der(&der).unwrap();
        let made = cert_hash(&certificate).unwrap();
        assert_eq!(made.as_bytes(), hash(&der), "{algorithm:?}");
        assert!(made.hash_alg().is_none() && made.pvno() == Pvno::cmp2000);
        let status = cert_status(&made, Int::small(0));
        assert!(status.hash_alg.is_none());
        assert_eq!(status.status_info.as_ref().unwrap().status, PKIStatus::accepted);
        assert_eq!(status.confirms(Pvno::cmp2000, &certificate), Ok(true));
        assert_eq!(status.confirms(Pvno::cmp2021, &certificate), Ok(true));
        let another = Certificate::from_der(&issued).unwrap();
        if der != issued {
            let refused = status.confirms(Pvno::cmp2000, &another);
            assert_eq!(fail_info(refused), PKIFailureInfo::badCertId);
        }
    };
    let sha1 = |data: &[u8]| SHA1::hash(data).to_vec();
    let sha224 = |data: &[u8]| SHA224::hash(data).to_vec();
    let sha256 = |data: &[u8]| SHA256::hash(data).to_vec();
    let sha384 = |data: &[u8]| SHA384::hash(data).to_vec();
    let sha512 = |data: &[u8]| SHA512::hash(data).to_vec();
    let shake128 = |data: &[u8]| SHAKE128::hash(data).to_vec();
    let shake256 = |data: &[u8]| SHAKE256::hash(data).to_vec();
    let plain = AlgorithmIdentifier::new;
    check(plain(ECDSA_WITH_SHA224), sha224);
    check(plain(ECDSA_WITH_SHA256), sha256);
    check(plain(ECDSA_WITH_SHA384), sha384);
    check(plain(ECDSA_WITH_SHA512), sha512);
    // id-ecdsa-with-shake128 and id-ecdsa-with-shake256.
    check(plain(oid!("1.3.6.1.5.5.7.6.32")), shake128);
    check(plain(oid!("1.3.6.1.5.5.7.6.33")), shake256);
    assert_eq!(shake128(&issued).len(), 32);
    for (algorithm, hash) in [
        (SHA1_WITH_RSA_ENCRYPTION, sha1 as fn(&[u8]) -> Vec<u8>),
        (SHA224_WITH_RSA_ENCRYPTION, sha224),
        (SHA256_WITH_RSA_ENCRYPTION, sha256),
        (SHA384_WITH_RSA_ENCRYPTION, sha384),
        (SHA512_WITH_RSA_ENCRYPTION, sha512),
    ] {
        check(
            AlgorithmIdentifier { algorithm, parameters: Some(AlgorithmParameters::Null(Null)) },
            hash,
        );
    }
    check(pss(&pss_params(None)), sha1);
    check(pss(&pss_params(Some(&ID_SHA256))), sha256);
    check(pss(&pss_params(Some(&ID_SHA384))), sha384);
    check(pss(&pss_params(Some(&ID_SHA512))), sha512);
    check(plain(ID_RSASSA_PSS_SHAKE128), shake128);
    check(plain(ID_RSASSA_PSS_SHAKE256), shake256);
    check(plain(SM2_WITH_SM3), |data| SM3::hash(data).to_vec());
    // RFC 9481 Section 3.3: "SHA512 if ... Ed25519 or SHAKE256 with d=512 if ... Ed448".
    check(plain(ID_ED25519), sha512);
    check(plain(ID_ED448), shake256);
    assert_eq!(shake256(&issued).len(), 64);

    let refused = |algorithm| {
        let der = signed_under(&issued, algorithm);
        cert_hash(&Certificate::from_der(&der).unwrap())
    };
    assert_eq!(fail_info(refused(plain(ID_RSASSA_PSS))), PKIFailureInfo::badAlg);
    let unknown = pss_params(Some(&oid!("1.2.3")));
    assert_eq!(fail_info(refused(pss(&unknown))), PKIFailureInfo::badAlg);
    assert!(matches!(refused(pss(&[4, 0])), Err(CMPError::ASN1(_))));
}

/// Where the signature algorithm has no hash, it is named, and the message is `cmp2021`'s.
#[test]
fn a_hash_that_is_named() {
    let issued = issued();
    // HashML-DSA-44, -65 and -87 with SHA-512 (sigAlgs 32 to 34), HSS/LMS, and arcs beside those
    // that have a hash.
    for algorithm in [
        oid!("2.16.840.1.101.3.4.3.16"),
        oid!("2.16.840.1.101.3.4.3.32"),
        oid!("2.16.840.1.101.3.4.3.33"),
        oid!("2.16.840.1.101.3.4.3.34"),
        oid!("2.16.840.1.101.3.4.3.47"),
        oid!("2.16.840.1.101.3.4.3.18.1"),
        oid!("1.3.6.1.5.5.7.6.36"),
        oid!("1.3.6.1.5.5.7.6.55"),
        ID_ALG_HSS_LMS_HASHSIG,
        oid!("1.2.3.4"),
    ] {
        let der = signed_under(&issued, AlgorithmIdentifier::new(algorithm));
        let certificate = Certificate::from_der(&der).unwrap();
        let hash = cert_hash(&certificate).unwrap();
        assert_eq!(hash.as_bytes(), SHA512::hash(&der));
        assert_eq!(hash.hash_alg(), Some(AlgorithmIdentifier::new(ID_SHA512)));
        assert_eq!(hash.pvno(), Pvno::cmp2021);
        let statuses = [cert_status(&hash, Int::small(0))];
        let builder = |pvno| {
            let header = PKIHeader::new(pvno, null_dn(), null_dn());
            PKIMessageBuilder::new(header, PKIBody::certConf(SequenceOf::from_slice(&statuses)))
        };
        let plain = CertStatus { hash_alg: None, ..statuses[0].clone() };
        for pvno in [Pvno::cmp1999, Pvno::cmp2000] {
            let refused = builder(pvno).encode();
            assert!(matches!(refused, Err(CMPError::InvalidForCreation(_))));
            // In any of them.
            let both = [plain.clone(), statuses[0].clone()];
            let both = PKIBody::certConf(SequenceOf::from_slice(&both));
            let header = PKIHeader::new(pvno, null_dn(), null_dn());
            let refused = PKIMessageBuilder::new(header, both).encode();
            assert!(matches!(refused, Err(CMPError::InvalidForCreation(_))));
        }
        in_der_and_ber(&builder(hash.pvno()).encode().unwrap(), |message| {
            let PKIBody::certConf(statuses) = message.body() else { panic!() };
            let status = statuses.iter().next().unwrap().unwrap();
            assert_eq!(status.confirms(message.header().pvno, &certificate), Ok(true));
            for pvno in [Pvno::cmp1999, Pvno::cmp2000] {
                let old = status.confirms(pvno, &certificate);
                assert_eq!(fail_info(old), PKIFailureInfo::badDataFormat);
            }
        });
        // The same hash without its name.
        let unnamed = CertStatus { hash_alg: None, ..statuses[0].clone() };
        for pvno in [Pvno::cmp2000, Pvno::cmp2021] {
            let refused = unnamed.confirms(pvno, &certificate);
            assert_eq!(fail_info(refused), PKIFailureInfo::badAlg);
        }
    }
}

type HashFn = fn(&[u8]) -> Vec<u8>;

/// The signature algorithms without a hash of their own for which one is taken, a row for each. RFC
/// 9881 Section 2: id-ml-dsa-44, -65, -87. RFC 9909 Section 3: id-slh-dsa-*, from 20, and
/// id-hash-slh-dsa-*, from 35. RFC 10073 Section 6 and RFC 10082 Section 2: id-MLDSA*, from 37.
fn unnamed() -> Vec<(OID<'static>, HashFn)> {
    let sha256: HashFn = |data| SHA256::hash(data).to_vec();
    let sha512: HashFn = |data| SHA512::hash(data).to_vec();
    let shake128: HashFn = |data| SHAKE128::hash(data).to_vec();
    let shake256: HashFn = |data| SHAKE256::hash(data).to_vec();
    assert_eq!((shake128(b"").len(), shake256(b"").len()), (32, 64));
    vec![
        (oid!("2.16.840.1.101.3.4.3.17"), sha512),
        (oid!("2.16.840.1.101.3.4.3.18"), sha512),
        (oid!("2.16.840.1.101.3.4.3.19"), sha512),
        (oid!("2.16.840.1.101.3.4.3.20"), sha256),
        (oid!("2.16.840.1.101.3.4.3.21"), sha256),
        (oid!("2.16.840.1.101.3.4.3.22"), sha512),
        (oid!("2.16.840.1.101.3.4.3.23"), sha512),
        (oid!("2.16.840.1.101.3.4.3.24"), sha512),
        (oid!("2.16.840.1.101.3.4.3.25"), sha512),
        (oid!("2.16.840.1.101.3.4.3.26"), shake128),
        (oid!("2.16.840.1.101.3.4.3.27"), shake128),
        (oid!("2.16.840.1.101.3.4.3.28"), shake256),
        (oid!("2.16.840.1.101.3.4.3.29"), shake256),
        (oid!("2.16.840.1.101.3.4.3.30"), shake256),
        (oid!("2.16.840.1.101.3.4.3.31"), shake256),
        (oid!("2.16.840.1.101.3.4.3.35"), sha256),
        (oid!("2.16.840.1.101.3.4.3.36"), sha256),
        (oid!("2.16.840.1.101.3.4.3.37"), sha512),
        (oid!("2.16.840.1.101.3.4.3.38"), sha512),
        (oid!("2.16.840.1.101.3.4.3.39"), sha512),
        (oid!("2.16.840.1.101.3.4.3.40"), sha512),
        (oid!("2.16.840.1.101.3.4.3.41"), shake128),
        (oid!("2.16.840.1.101.3.4.3.42"), shake128),
        (oid!("2.16.840.1.101.3.4.3.43"), shake256),
        (oid!("2.16.840.1.101.3.4.3.44"), shake256),
        (oid!("2.16.840.1.101.3.4.3.45"), shake256),
        (oid!("2.16.840.1.101.3.4.3.46"), shake256),
        (oid!("1.3.6.1.5.5.7.6.37"), sha256),
        (oid!("1.3.6.1.5.5.7.6.38"), sha256),
        (oid!("1.3.6.1.5.5.7.6.39"), sha512),
        (oid!("1.3.6.1.5.5.7.6.40"), sha256),
        (oid!("1.3.6.1.5.5.7.6.41"), sha512),
        (oid!("1.3.6.1.5.5.7.6.42"), sha512),
        (oid!("1.3.6.1.5.5.7.6.43"), sha512),
        (oid!("1.3.6.1.5.5.7.6.44"), sha512),
        (oid!("1.3.6.1.5.5.7.6.45"), sha512),
        (oid!("1.3.6.1.5.5.7.6.46"), sha512),
        (oid!("1.3.6.1.5.5.7.6.47"), sha512),
        (oid!("1.3.6.1.5.5.7.6.48"), sha512),
        (oid!("1.3.6.1.5.5.7.6.49"), sha512),
        (oid!("1.3.6.1.5.5.7.6.50"), sha512),
        (oid!("1.3.6.1.5.5.7.6.51"), shake256),
        (oid!("1.3.6.1.5.5.7.6.52"), sha512),
        (oid!("1.3.6.1.5.5.7.6.53"), sha512),
        (oid!("1.3.6.1.5.5.7.6.54"), sha512),
    ]
}

/// A confirmation without a `hashAlg` of a certificate signed under each of them: one hash is
/// taken, the certificate's, and what is written here names SHA-512.
#[test]
fn a_hash_that_is_not_named() {
    let (issued, another) = (issued(), issued());
    for (algorithm, hash) in unnamed() {
        let algorithm = AlgorithmIdentifier::new(algorithm);
        let der = signed_under(&issued, algorithm.clone());
        let another = signed_under(&another, algorithm.clone());
        let certificate = Certificate::from_der(&der).unwrap();
        let written = cert_hash(&certificate).unwrap();
        assert_eq!(written.as_bytes(), SHA512::hash(&der));
        assert_eq!(written.hash_alg(), Some(AlgorithmIdentifier::new(ID_SHA512)));
        assert_eq!(written.pvno(), Pvno::cmp2021);

        let expected = hash(&der);
        let confirms = |pvno, hash: &[u8], hash_alg| {
            CertStatus {
                cert_hash: OctetString::new(hash),
                cert_req_id: Int::small(0),
                status_info: None,
                hash_alg,
            }
            .confirms(pvno, &certificate)
        };
        let bad = PKIFailureInfo::badCertId;
        for pvno in [Pvno::cmp2000, Pvno::cmp2021] {
            assert_eq!(confirms(pvno, &expected, None), Ok(true), "{algorithm:?}");
            assert_eq!(fail_info(confirms(pvno, &hash(&another), None)), bad);
            for other in [
                &SHA256::hash(&der)[..],
                &SHA384::hash(&der),
                &SHA512::hash(&der),
                &SHAKE128::hash(&der),
                &SHAKE256::hash(&der),
                &SHAKE256::hash(&der)[..32],
                &expected[..expected.len() - 1],
                &[],
            ] {
                if other != expected {
                    assert_eq!(fail_info(confirms(pvno, other, None)), bad, "{algorithm:?}");
                }
            }
        }
        // With a name it is that hash and no other.
        let named = || Some(AlgorithmIdentifier::new(ID_SHA384));
        assert_eq!(confirms(Pvno::cmp2021, &SHA384::hash(&der), named()), Ok(true));
        assert_eq!(fail_info(confirms(Pvno::cmp2021, &expected, named())), bad);
        let old = confirms(Pvno::cmp2000, &SHA384::hash(&der), named());
        assert_eq!(fail_info(old), PKIFailureInfo::badDataFormat);
    }
}

/// What a CA takes for a confirmation of a certificate signed with ECDSA and SHA-256.
#[test]
fn what_confirms() {
    let der = issued();
    let certificate = Certificate::from_der(&der).unwrap();
    let sha256 = SHA256::hash(&der);
    let confirms = |pvno, hash: &[u8], hash_alg, status_info| {
        CertStatus {
            cert_hash: OctetString::new(hash),
            cert_req_id: Int::small(0),
            status_info,
            hash_alg,
        }
        .confirms(pvno, &certificate)
    };
    let (old, new) = (Pvno::cmp2000, Pvno::cmp2021);
    let accepted = || Some(PKIStatusInfo::accepted());
    // "omission of the statusInfo field indicates acceptance".
    assert_eq!(confirms(old, &sha256, None, None), Ok(true));
    assert_eq!(confirms(old, &sha256, None, accepted()), Ok(true));

    // Another hash than the rule's is taken by its name alone.
    let named = |algorithm| Some(AlgorithmIdentifier::new(algorithm));
    let bad_id = PKIFailureInfo::badCertId;
    for (algorithm, hash) in [
        (ID_SHA224, SHA224::hash(&der).to_vec()),
        (ID_SHA384, SHA384::hash(&der).to_vec()),
        (ID_SHA512, SHA512::hash(&der).to_vec()),
        (oid!("2.16.840.1.101.3.4.2.8"), SHA3_256::hash(&der).to_vec()),
        (oid!("2.16.840.1.101.3.4.2.9"), SHA3_384::hash(&der).to_vec()),
        (ID_SHAKE128, SHAKE128::hash(&der).to_vec()),
        (ID_SHAKE256, SHAKE256::hash(&der).to_vec()),
    ] {
        assert_eq!(confirms(new, &hash, named(algorithm.clone()), accepted()), Ok(true));
        assert_eq!(fail_info(confirms(new, &hash, None, accepted())), bad_id);
        assert_eq!(fail_info(confirms(new, &sha256, named(algorithm), None)), bad_id);
    }
    assert_eq!(confirms(new, &sha256, named(ID_SHA256), None), Ok(true));
    let null = |algorithm| {
        Some(AlgorithmIdentifier { algorithm, parameters: Some(AlgorithmParameters::Null(Null)) })
    };
    assert_eq!(confirms(new, &sha256, null(ID_SHA256), None), Ok(true));
    let odd = Some(AlgorithmIdentifier {
        algorithm: ID_SHA256,
        parameters: Some(AlgorithmParameters::OID(ID_SHA1)),
    });
    let (sha1, sm3) = (SHA1::hash(&der), SM3::hash(&der));
    for (hash, hash_alg) in [
        (&sha1[..], named(ID_SHA1)),
        (&sm3, named(ID_SM3)),
        (&sha256, named(oid!("1.2.3"))),
        (&sha256, named(ECDSA_WITH_SHA256)),
        (&sha256, odd),
        (&SHAKE256::hash(&der), pss_like(ID_SHAKE256_LEN)),
    ] {
        let refused = confirms(new, hash, hash_alg, None);
        assert_eq!(fail_info(refused), PKIFailureInfo::badAlg);
    }

    // Another certificate's hash, and parts of this one's.
    for hash in [&SHA256::hash(b"")[..], &sha256[..31], &[], &[0; 32], &sha1] {
        assert_eq!(fail_info(confirms(old, hash, None, accepted())), bad_id);
    }

    // The status.
    let mut bits = [0; 8];
    let fail_bits = PKIFailureInfo::from_bits(PKIFailureInfo::badCertTemplate, &mut bits).unwrap();
    let rejection = || Some(PKIStatusInfo::rejection(fail_bits.clone()));
    assert_eq!(confirms(old, &sha256, None, rejection()), Ok(false));
    assert_eq!(confirms(old, &[], None, rejection()), Ok(false));
    for hash_alg in [named(ID_SHA512), named(ID_SHA1)] {
        assert_eq!(confirms(new, &sha256, hash_alg, rejection()), Ok(false));
    }
    for status in [
        PKIStatus::grantedWithMods,
        PKIStatus::waiting,
        PKIStatus::revocationWarning,
        PKIStatus::keyUpdateWarning,
    ] {
        let info = Some(PKIStatusInfo { status, ..PKIStatusInfo::accepted() });
        let refused = confirms(old, &sha256, None, info);
        assert_eq!(fail_info(refused), PKIFailureInfo::badDataFormat);
    }
    let info = Some(PKIStatusInfo { status: PKIStatus::accepted, ..rejection().unwrap() });
    let refused = confirms(old, &sha256, None, info);
    assert_eq!(fail_info(refused), PKIFailureInfo::badDataFormat);
}

/// `algorithm` with the parameters of a length, which are not read.
fn pss_like(algorithm: OID<'static>) -> Option<AlgorithmIdentifier<'static>> {
    let parameters = AlgorithmParameters::Unknown(Any::from_der(&[2, 2, 2, 0]).unwrap());
    Some(AlgorithmIdentifier { algorithm, parameters: Some(parameters) })
}

/// The hash is over the DER form, whichever way the certificate came.
#[test]
fn a_certificate_in_ber() {
    let issued = issued();
    let params = pss_params(Some(&ID_SHA384));
    for der in [issued.clone(), signed_under(&issued, pss(&params))] {
        let expected = cert_hash(&Certificate::from_der(&der).unwrap()).unwrap();
        let ber = ber_around(&der, &|_| false);
        assert_ne!(ber, der);
        let mut scratch = Vec::new();
        let certificate = Certificate::from_ber_vec_backed(&ber, &mut scratch).unwrap();
        let hash = cert_hash(&certificate).unwrap();
        assert_eq!(hash.as_bytes(), expected.as_bytes());
        assert_eq!(
            cert_status(&hash, Int::small(0)).confirms(Pvno::cmp2000, &certificate),
            Ok(true)
        );
    }
    let read = Certificate::from_der(&issued).unwrap();
    let built =
        Certificate::new(read.tbs().clone(), read.signature_algorithm, read.signature_value);
    let refused = cert_hash(&built);
    assert!(matches!(refused, Err(CMPError::PKIX(PKIXError::NoSignedBytes))), "{refused:?}");
}

/// The hashes that bc-java confirms with.
#[test]
fn with_bc_java() {
    let issued = issued();
    let (sha256, sha512) = (pss_params(Some(&ID_SHA256)), pss_params(Some(&ID_SHA512)));
    let certificates = [
        AlgorithmIdentifier::new(oid!("1.3.6.1.5.5.7.6.32")),
        AlgorithmIdentifier::new(oid!("1.3.6.1.5.5.7.6.33")),
        AlgorithmIdentifier::new(ECDSA_WITH_SHA256),
        AlgorithmIdentifier::new(ECDSA_WITH_SHA384),
        AlgorithmIdentifier::new(SHA512_WITH_RSA_ENCRYPTION),
        pss(&sha256),
        pss(&sha512),
        AlgorithmIdentifier::new(ID_ED25519),
        AlgorithmIdentifier::new(ID_ED448),
        AlgorithmIdentifier::new(SM2_WITH_SM3),
    ]
    .map(|algorithm| signed_under(&issued, algorithm));
    // These have no hash of their own, and bc-java sends its own choice without a name.
    let unnamed = unnamed()
        .into_iter()
        .map(|(algorithm, _)| signed_under(&issued, AlgorithmIdentifier::new(algorithm)));
    let ruled = certificates.len();
    let certificates: Vec<_> = certificates.into_iter().chain(unnamed).collect();
    let hex: Vec<_> = certificates.iter().map(|der| to_hex(der)).collect();
    let args: Vec<&str> = std::iter::once("confirm").chain(hex.iter().map(|s| &s[..])).collect();
    let Some(output) = bc_java(&args) else { return };
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let theirs = String::from_utf8_lossy(&output.stdout).to_string();
    assert_eq!(theirs.lines().count(), certificates.len());
    for (place, (der, theirs)) in certificates.iter().zip(theirs.lines()).enumerate() {
        let (certificate, theirs) = (Certificate::from_der(der).unwrap(), from_hex(theirs));
        if place < ruled {
            assert_eq!(cert_hash(&certificate).unwrap().as_bytes(), theirs);
        }
        let status = CertStatus {
            cert_hash: OctetString::new(&theirs),
            cert_req_id: Int::small(0),
            status_info: None,
            hash_alg: None,
        };
        assert_eq!(status.confirms(Pvno::cmp2000, &certificate), Ok(true), "{place}");
    }
}
