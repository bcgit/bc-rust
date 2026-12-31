//! What `TimeStampToken::verify` holds a token and the TSA's certificate to: the extended
//! key usage of RFC 3161 Section 2.3, the signature, and the signing-certificate attributes
//! of RFC 2634 Section 5.4 and RFC 5035, one refusal at a time. The tokens no TSA would
//! issue are put together a TLV at a time.
#![cfg(feature = "ecdsa")]

#[path = "tsp_common/mod.rs"]
mod common;

use bouncycastle_core::traits::{AlgorithmOID, HashOneShot};
use bouncycastle_digest::sha1::SHA1;
use bouncycastle_digest::sha2::{SHA224, SHA256, SHA384};
use bouncycastle_pkix::asn1::{Int, OID};
use bouncycastle_pkix::cms::CMSError;
use bouncycastle_pkix::operator::KeyVerifierProvider;
use bouncycastle_pkix::operator::oid::ID_SHA256;
use bouncycastle_pkix::tsp::{
    MessageImprint, TSPError, TSTInfo, TimeStampToken, check_tsa_certificate, oid as tsp_oid,
};
use bouncycastle_pkix::x509::{
    BasicConstraints, Certificate, ExtendedKeyUsage, KeyUsage, oid as x509_oid,
};
use common::{
    Handmade, POLICY, Tsa, attribute, gen_time, handmade_token, seq, signing_certificate_v2, tlv,
    token, tsa, tsa_with_extensions, tsa_with_usage,
};

const DIGEST: [u8; 32] = [0x6B; 32];

fn info() -> TSTInfo<'static> {
    TSTInfo::new(
        POLICY,
        MessageImprint::new(ID_SHA256, &DIGEST),
        Int::new(&[0x2A]).unwrap(),
        gen_time(),
    )
}

fn info_der() -> Vec<u8> {
    let mut out = vec![0u8; 256];
    let len = info().encode_out(&mut out).unwrap();
    out.truncate(len);
    out
}

/// What `verify` makes of a token `tsa` signs by hand with these further attributes, or
/// with no signed attributes at all.
fn verified(tsa: &Tsa, attributes: Option<Vec<Vec<u8>>>) -> Result<(), TSPError> {
    let content = info_der();
    let token = handmade_token(
        tsa,
        &Handmade {
            e_content_type: tsp_oid::ID_CT_TST_INFO,
            content: Some(&content),
            attributes,
            signers: 1,
        },
    );
    let token = TimeStampToken::from_ber(&token, &mut []).unwrap();
    token.verify(&tsa.certificate, &KeyVerifierProvider::new(&tsa.pk))
}

/// An `ESSCertIDv2` from its parts, each already encoded.
fn cert_id_v2(algorithm: Option<&[u8]>, hash: &[u8], issuer_serial: Option<&[u8]>) -> Vec<u8> {
    seq(&[algorithm.unwrap_or(&[]), &tlv(0x04, hash), issuer_serial.unwrap_or(&[])])
}

/// The signing-certificate-v2 attribute over these identifiers.
fn v2(ids: &[Vec<u8>]) -> Vec<u8> {
    attribute(&tsp_oid::ID_AA_SIGNING_CERTIFICATE_V2, &seq(&[&tlv(0x30, &ids.concat())]))
}

/// The signing-certificate attribute over identifiers of these SHA-1 hashes.
fn v1(hashes: &[&[u8]]) -> Vec<u8> {
    let ids: Vec<u8> = hashes.iter().flat_map(|hash| seq(&[&tlv(0x04, hash)])).collect();
    attribute(&tsp_oid::ID_AA_SIGNING_CERTIFICATE, &seq(&[&tlv(0x30, &ids)]))
}

/// An AlgorithmIdentifier for the hash whose OID TLV is `oid_der`, the parameters as given.
fn hash_algorithm(oid_der: &[u8], parameters: &[u8]) -> Vec<u8> {
    seq(&[oid_der, parameters])
}

/// The `IssuerSerial` of the certificates `common::tsa` makes, with this serial number and
/// these general names.
fn issuer_serial(names: &[Vec<u8>], serial: &[u8]) -> Vec<u8> {
    seq(&[&tlv(0x30, &names.concat()), &tlv(0x02, serial)])
}

/// `directoryName [4]` of a one-attribute name with this common name.
fn directory_name(common_name: &str) -> Vec<u8> {
    let cn = seq(&[&common::oid(&x509_oid::ID_AT_COMMON_NAME), &tlv(0x0C, common_name.as_bytes())]);
    tlv(0xA4, &seq(&[&tlv(0x31, &cn)]))
}

#[test]
fn the_extended_key_usage_must_be_critical_and_time_stamping_alone() {
    const STAMPING: OID<'static> = x509_oid::ID_KP_TIME_STAMPING;
    const SIGNING: OID<'static> = x509_oid::ID_KP_CODE_SIGNING;
    let attributes = |tsa: &Tsa| Some(vec![signing_certificate_v2(&tsa.certificate)]);
    let refused = Err(TSPError::ExtendedKeyUsage);

    let good = tsa();
    assert_eq!(verified(&good, attributes(&good)), Ok(()));
    check_tsa_certificate(&Certificate::from_der(&good.certificate).unwrap()).unwrap();

    let cases: [Option<(bool, &[OID<'static>])>; 6] = [
        None,
        Some((false, &[STAMPING])),
        Some((true, &[SIGNING])),
        Some((true, &[STAMPING, SIGNING])),
        Some((true, &[SIGNING, STAMPING])),
        Some((true, &[STAMPING, STAMPING])),
    ];
    for usage in cases {
        let tsa = tsa_with_usage(usage);
        assert_eq!(verified(&tsa, attributes(&tsa)), refused, "{usage:?}");
        let certificate = Certificate::from_der(&tsa.certificate).unwrap();
        assert_eq!(check_tsa_certificate(&certificate), refused, "{usage:?}");
    }

    // Extensions, and no extended key usage among them.
    let mut bc = [0u8; 16];
    let mut bits = [0u8; 2];
    let mut ku = [0u8; 16];
    let others = [
        BasicConstraints::end_entity().to_extension(true, &mut bc).unwrap(),
        KeyUsage::from_bits(KeyUsage::digitalSignature, &mut bits)
            .unwrap()
            .to_extension(true, &mut ku)
            .unwrap(),
    ];
    let tsa = tsa_with_extensions(&others);
    assert_eq!(verified(&tsa, attributes(&tsa)), refused);
    // And with it beside them, accepted.
    let mut eku = [0u8; 32];
    let with_usage = [
        others[0].clone(),
        ExtendedKeyUsage::from_slice(&[STAMPING]).to_extension(true, &mut eku).unwrap(),
        others[1].clone(),
    ];
    let tsa = tsa_with_extensions(&with_usage);
    assert_eq!(verified(&tsa, attributes(&tsa)), Ok(()));
}

#[test]
fn the_certificate_given_must_be_one() {
    let tsa = tsa();
    let token = token::<SHA256>(&tsa, &info(), false);
    let token = TimeStampToken::from_ber(&token, &mut []).unwrap();
    let provider = KeyVerifierProvider::new(&tsa.pk);
    assert!(matches!(token.verify(&[], &provider), Err(TSPError::ASN1(_))));
    assert!(matches!(token.verify(&tsa.certificate[..100], &provider), Err(TSPError::ASN1(_))));
    let mut trailing = tsa.certificate.clone();
    trailing.push(0);
    assert!(matches!(token.verify(&trailing, &provider), Err(TSPError::ASN1(_))));
}

#[test]
fn another_key_or_another_certificate_is_refused() {
    let a = tsa();
    let b = tsa();
    let token = token::<SHA256>(&a, &info(), true);
    let token = TimeStampToken::from_ber(&token, &mut []).unwrap();
    token.verify(&a.certificate, &KeyVerifierProvider::new(&a.pk)).unwrap();
    // B's key does not verify A's signature.
    assert!(matches!(
        token.verify(&a.certificate, &KeyVerifierProvider::new(&b.pk)),
        Err(TSPError::Signature(_))
    ));
    // A's key does, and B's certificate is not the one the token names.
    assert_eq!(
        token.verify(&b.certificate, &KeyVerifierProvider::new(&a.pk)),
        Err(TSPError::SigningCertificateMismatch)
    );
    assert_eq!(
        token.verify_as::<SHA256, _>(&b.certificate, &KeyVerifierProvider::new(&a.pk)),
        Err(TSPError::SigningCertificateMismatch)
    );
}

#[test]
fn a_changed_tst_info_or_signature_is_refused() {
    let tsa = tsa();
    let provider = KeyVerifierProvider::new(&tsa.pk);
    let token = token::<SHA256>(&tsa, &info(), false);
    TimeStampToken::from_ber(&token, &mut []).unwrap().verify(&tsa.certificate, &provider).unwrap();

    // The serial number inside the TSTInfo: INTEGER 0x2A becomes 0x2B.
    let serial = token.windows(3).position(|w| w == [0x02, 0x01, 0x2A]).unwrap();
    let mut changed = token.clone();
    changed[serial + 2] = 0x2B;
    let read = TimeStampToken::from_ber(&changed, &mut []).unwrap();
    assert_eq!(read.tst_info().serial_number, Int::new(&[0x2B]).unwrap());
    assert_eq!(
        read.verify(&tsa.certificate, &provider),
        Err(TSPError::CMS(CMSError::MessageDigestMismatch))
    );

    // The hash inside the signing-certificate-v2 attribute, which the signature covers.
    let hash = SHA256::hash(&tsa.certificate);
    let at = token.windows(32).position(|w| w == hash).unwrap();
    let mut changed = token.clone();
    changed[at] ^= 1;
    let read = TimeStampToken::from_ber(&changed, &mut []).unwrap();
    assert!(matches!(read.verify(&tsa.certificate, &provider), Err(TSPError::Signature(_))));
}

#[test]
fn a_signing_certificate_attribute_is_required() {
    let tsa = tsa();
    // Only content-type and message-digest.
    assert_eq!(verified(&tsa, Some(vec![])), Err(TSPError::MissingSigningCertificate));
    // No signed attributes, which content that is not id-data must have (RFC 5652 Section
    // 5.3).
    assert_eq!(verified(&tsa, None), Err(TSPError::CMS(CMSError::NoSignedAttributes)));
    // An attribute that lists no certificate.
    assert_eq!(verified(&tsa, Some(vec![v2(&[])])), Err(TSPError::MissingSigningCertificate));
    assert_eq!(verified(&tsa, Some(vec![v1(&[])])), Err(TSPError::MissingSigningCertificate));
}

#[test]
fn the_first_identifier_must_be_the_certificates_hash() {
    let tsa = tsa();
    let sha256 = SHA256::hash(&tsa.certificate);
    let sha1 = SHA1::hash(&tsa.certificate);
    let other256 = SHA256::hash(b"another certificate");
    let other1 = SHA1::hash(b"another certificate");
    let refused = Err(TSPError::SigningCertificateMismatch);
    let id = |hash: &[u8]| cert_id_v2(None, hash, None);

    assert_eq!(verified(&tsa, Some(vec![v2(&[id(&sha256)])])), Ok(()));
    assert_eq!(verified(&tsa, Some(vec![v2(&[id(&other256)])])), refused);
    assert_eq!(verified(&tsa, Some(vec![v2(&[id(&sha256[..31])])])), refused);
    assert_eq!(verified(&tsa, Some(vec![v1(&[&sha1])])), Ok(()));
    assert_eq!(verified(&tsa, Some(vec![v1(&[&other1])])), refused);
    // A SHA-256 hash is not what the SHA-1 attribute holds.
    assert_eq!(verified(&tsa, Some(vec![v1(&[&sha256])])), refused);

    // Only the first identifier is the signer's; the others limit the path, which is not
    // looked at here.
    assert_eq!(verified(&tsa, Some(vec![v2(&[id(&sha256), id(&other256)])])), Ok(()));
    assert_eq!(verified(&tsa, Some(vec![v2(&[id(&other256), id(&sha256)])])), refused);
    assert_eq!(verified(&tsa, Some(vec![v1(&[&sha1, &other1])])), Ok(()));
    assert_eq!(verified(&tsa, Some(vec![v1(&[&other1, &sha1])])), refused);
}

#[test]
fn both_attributes_are_each_evaluated() {
    let tsa = tsa();
    let sha256 = SHA256::hash(&tsa.certificate);
    let sha1 = SHA1::hash(&tsa.certificate);
    let other = [0x99; 32];
    let refused = Err(TSPError::SigningCertificateMismatch);
    let good_v2 = || v2(&[cert_id_v2(None, &sha256, None)]);
    let bad_v2 = || v2(&[cert_id_v2(None, &other, None)]);

    assert_eq!(verified(&tsa, Some(vec![v1(&[&sha1]), good_v2()])), Ok(()));
    assert_eq!(verified(&tsa, Some(vec![v1(&[&sha1]), bad_v2()])), refused);
    assert_eq!(verified(&tsa, Some(vec![v1(&[&other[..20]]), good_v2()])), refused);

    // `verify_as` takes one hash, so a token with both is not for it.
    let content = info_der();
    let token = handmade_token(
        &tsa,
        &Handmade {
            e_content_type: tsp_oid::ID_CT_TST_INFO,
            content: Some(&content),
            attributes: Some(vec![v1(&[&sha1]), good_v2()]),
            signers: 1,
        },
    );
    let token = TimeStampToken::from_ber(&token, &mut []).unwrap();
    let provider = KeyVerifierProvider::new(&tsa.pk);
    assert_eq!(
        token.verify_as::<SHA256, _>(&tsa.certificate, &provider),
        Err(TSPError::CertificateHashAlgorithm)
    );
    assert_eq!(
        token.verify_as::<SHA1, _>(&tsa.certificate, &provider),
        Err(TSPError::CertificateHashAlgorithm)
    );
}

#[test]
fn the_identifiers_hash_algorithm_is_read_and_held_to_the_ones_supported() {
    let tsa = tsa();
    let sha256 = SHA256::hash(&tsa.certificate);
    let sha384 = SHA384::hash(&tsa.certificate);
    let sha224 = SHA224::hash(&tsa.certificate);
    let sha1 = SHA1::hash(&tsa.certificate);
    let null = [0x05, 0x00];
    let with = |algorithm: &[u8], hash: &[u8]| {
        verified(&tsa, Some(vec![v2(&[cert_id_v2(Some(algorithm), hash, None)])]))
    };

    // SHA-384, parameters absent or NULL.
    assert_eq!(with(&hash_algorithm(SHA384::OID_DER, &[]), &sha384), Ok(()));
    assert_eq!(with(&hash_algorithm(SHA384::OID_DER, &null), &sha384), Ok(()));
    // The algorithm named is the one used: a SHA-256 hash under SHA-384's name is refused.
    assert_eq!(
        with(&hash_algorithm(SHA384::OID_DER, &[]), &sha256),
        Err(TSPError::SigningCertificateMismatch)
    );
    // SHA-256 written out, which DER would omit, and with NULL, which is not the DEFAULT.
    assert_eq!(with(&hash_algorithm(SHA256::OID_DER, &[]), &sha256), Ok(()));
    assert_eq!(with(&hash_algorithm(SHA256::OID_DER, &null), &sha256), Ok(()));
    // SHA-1 in the v2 attribute, which RFC 5035 discourages and allows.
    assert_eq!(with(&hash_algorithm(SHA1::OID_DER, &[]), &sha1), Ok(()));
    // SHA-224 is not one of the four.
    assert_eq!(
        with(&hash_algorithm(SHA224::OID_DER, &[]), &sha224),
        Err(TSPError::CertificateHashAlgorithm)
    );
    // Parameters that are neither absent nor NULL.
    assert_eq!(
        with(&hash_algorithm(SHA384::OID_DER, &[0x04, 0x00]), &sha384),
        Err(TSPError::CertificateHashAlgorithm)
    );
}

#[test]
fn an_issuer_and_serial_number_given_must_be_the_certificates() {
    let tsa = tsa();
    let sha256 = SHA256::hash(&tsa.certificate);
    let refused = Err(TSPError::SigningCertificateMismatch);
    let with = |issuer_serial: &[u8]| {
        verified(&tsa, Some(vec![v2(&[cert_id_v2(None, &sha256, Some(issuer_serial))])]))
    };
    let name = || directory_name("TSP test TSA");

    assert_eq!(with(&issuer_serial(&[name()], &[0x51, 0x07])), Ok(()));
    assert_eq!(with(&issuer_serial(&[name()], &[0x51, 0x08])), refused);
    assert_eq!(with(&issuer_serial(&[directory_name("TSP test TSB")], &[0x51, 0x07])), refused);
    // "The issuer MUST contain only the issuer name from the certificate encoded in the
    // directoryName choice": two names, or a name of another kind, do not name it.
    assert_eq!(with(&issuer_serial(&[name(), name()], &[0x51, 0x07])), refused);
    assert_eq!(with(&issuer_serial(&[tlv(0x82, b"tsa.example")], &[0x51, 0x07])), refused);

    // The same in the SHA-1 attribute.
    let sha1 = SHA1::hash(&tsa.certificate);
    let v1_with = |issuer_serial: &[u8]| {
        let id = seq(&[&tlv(0x04, &sha1), issuer_serial]);
        let attribute = attribute(&tsp_oid::ID_AA_SIGNING_CERTIFICATE, &seq(&[&seq(&[&id])]));
        verified(&tsa, Some(vec![attribute]))
    };
    assert_eq!(v1_with(&issuer_serial(&[name()], &[0x51, 0x07])), Ok(()));
    assert_eq!(v1_with(&issuer_serial(&[name()], &[0x51, 0x06])), refused);
}

#[test]
fn a_repeated_or_malformed_attribute_is_refused() {
    let tsa = tsa();
    let sha256 = SHA256::hash(&tsa.certificate);
    let sha1 = SHA1::hash(&tsa.certificate);
    let value = seq(&[&seq(&[&cert_id_v2(None, &sha256, None)])]);

    // Two attributes of one type.
    let twice = vec![signing_certificate_v2(&tsa.certificate); 2];
    assert_eq!(verified(&tsa, Some(twice)), Err(TSPError::RepeatedSigningCertificate));
    assert_eq!(
        verified(&tsa, Some(vec![v1(&[&sha1]); 2])),
        Err(TSPError::RepeatedSigningCertificate)
    );
    // One attribute with two values, and with none.
    let two_values = attribute(&tsp_oid::ID_AA_SIGNING_CERTIFICATE_V2, &value.repeat(2));
    assert_eq!(
        verified(&tsa, Some(vec![two_values])),
        Err(TSPError::CMS(CMSError::AttributeValueCount))
    );
    let no_value = attribute(&tsp_oid::ID_AA_SIGNING_CERTIFICATE_V2, &[]);
    assert_eq!(
        verified(&tsa, Some(vec![no_value])),
        Err(TSPError::CMS(CMSError::AttributeValueCount))
    );
    // A value that is not a SigningCertificateV2.
    let not_one = attribute(&tsp_oid::ID_AA_SIGNING_CERTIFICATE_V2, &tlv(0x04, &sha256));
    assert!(matches!(verified(&tsa, Some(vec![not_one])), Err(TSPError::ASN1(_))));
    // Policies after the identifiers are read past.
    let policy = seq(&[&common::oid(&POLICY)]);
    let with_policies = seq(&[&seq(&[&cert_id_v2(None, &sha256, None)]), &seq(&[&policy])]);
    let with_policies = attribute(&tsp_oid::ID_AA_SIGNING_CERTIFICATE_V2, &with_policies);
    assert_eq!(verified(&tsa, Some(vec![with_policies])), Ok(()));
}

/// A token is a signed-data, and its signer's CMS algorithm protection attribute (RFC
/// 6211 Section 3.1) is held to the signer's identifiers as any other's is.
#[test]
fn an_algorithm_protection_attribute_is_held_to_the_signer() {
    let tsa = tsa();
    let sha256 = seq(&[SHA256::OID_DER]);
    let ecdsa = |with: &OID<'_>| tlv(0xA1, &common::oid(with)[..]);
    let protection = |signature: &[u8]| {
        attribute(
            &bouncycastle_pkix::cms::oid::ID_AA_CMS_ALGORITHM_PROTECTION,
            &seq(&[&sha256, signature]),
        )
    };
    let certificate = || signing_certificate_v2(&tsa.certificate);
    let agrees = protection(&ecdsa(&x509_oid::ECDSA_WITH_SHA256));
    assert_eq!(verified(&tsa, Some(vec![certificate(), agrees])), Ok(()));
    let disagrees = protection(&ecdsa(&x509_oid::ECDSA_WITH_SHA384));
    assert_eq!(
        verified(&tsa, Some(vec![certificate(), disagrees])),
        Err(TSPError::CMS(CMSError::AlgorithmProtectionMismatch))
    );
}

/// The TLVs of `contents`, each with a definite length.
fn parts(contents: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut rest = contents;
    while !rest.is_empty() {
        let (header, len) = match rest[1] {
            short if short < 0x80 => (2, usize::from(short)),
            0x81 => (3, usize::from(rest[2])),
            _ => (4, usize::from(rest[2]) << 8 | usize::from(rest[3])),
        };
        out.push(rest[..header + len].to_vec());
        rest = &rest[header + len..];
    }
    out
}

/// The contents of a TLV with a definite length.
fn contents(tlv: &[u8]) -> &[u8] {
    match tlv[1] {
        short if short < 0x80 => &tlv[2..],
        0x81 => &tlv[3..],
        _ => &tlv[4..],
    }
}

/// `certificate` with member `index` of its `TBSCertificate` given by `change`.
fn with_tbs_member(certificate: &[u8], index: usize, change: impl Fn(&[u8]) -> Vec<u8>) -> Vec<u8> {
    let mut outer = parts(contents(certificate));
    let mut tbs = parts(contents(&outer[0]));
    tbs[index] = change(&tbs[index]);
    outer[0] = tlv(0x30, &tbs.concat());
    tlv(0x30, &outer.concat())
}

/// The TSA's certificate need not be in DER (it is read as `Certificate::from_ber` reads
/// one with no scratch), and it is hashed as it was given. The certificate's own signature
/// is no part of the check, so the name of the fourth form is another name.
#[test]
fn a_certificate_that_is_not_in_der_is_read() {
    const ISSUER: usize = 3;
    const EXTENSIONS: usize = 7;
    let original = tsa();
    let cn = |value: &[u8]| seq(&[&common::oid(&x509_oid::ID_AT_COMMON_NAME), &tlv(0x0C, value)]);
    let forms: [(&str, Vec<u8>); 4] = [
        (
            "a length in the long form",
            with_tbs_member(&original.certificate, ISSUER, |name| {
                let mut out = vec![0x30, 0x81, contents(name).len() as u8];
                out.extend_from_slice(contents(name));
                out
            }),
        ),
        (
            "an indefinite length",
            with_tbs_member(&original.certificate, ISSUER, |name| {
                [&[0x30, 0x80][..], contents(name), &[0, 0]].concat()
            }),
        ),
        (
            "a TRUE that is not FF",
            with_tbs_member(&original.certificate, EXTENSIONS, |extensions| {
                let at = extensions.windows(3).position(|w| w == [0x01, 0x01, 0xFF]).unwrap();
                let mut out = extensions.to_vec();
                out[at + 2] = 0x01;
                out
            }),
        ),
        (
            "a SET OF out of order",
            with_tbs_member(&original.certificate, ISSUER, |_| {
                seq(&[&tlv(0x31, &[cn(b"b"), cn(b"a")].concat())])
            }),
        ),
    ];
    let content = info_der();
    for (form, certificate) in forms {
        assert!(Certificate::from_der(&certificate).is_err(), "{form}");
        let tsa = Tsa { certificate, pk: original.pk, sk: original.sk.clone() };
        let signed = |named: &[u8]| {
            handmade_token(
                &tsa,
                &Handmade {
                    e_content_type: tsp_oid::ID_CT_TST_INFO,
                    content: Some(&content),
                    attributes: Some(vec![signing_certificate_v2(named)]),
                    signers: 1,
                },
            )
        };
        let token = signed(&tsa.certificate);
        let token = TimeStampToken::from_ber(&token, &mut []).unwrap();
        let provider = KeyVerifierProvider::new(&tsa.pk);
        assert_eq!(token.verify(&tsa.certificate, &provider), Ok(()), "{form}");
        assert_eq!(token.verify_as::<SHA256, _>(&tsa.certificate, &provider), Ok(()), "{form}");
        assert_eq!(token.verify_by_certificate(&tsa.certificate), Ok(()), "{form}");
        // A token that names the certificate's DER form does not name this one.
        let token = signed(&original.certificate);
        let token = TimeStampToken::from_ber(&token, &mut []).unwrap();
        assert_eq!(
            token.verify(&tsa.certificate, &provider),
            Err(TSPError::SigningCertificateMismatch),
            "{form}"
        );
    }

    // A string in segments needs a scratch, which `verify` has none of.
    let segmented = with_tbs_member(&original.certificate, EXTENSIONS, |extensions| {
        let mut list = parts(contents(&parts(contents(extensions))[0]));
        let mut extension = parts(contents(&list[0]));
        let value = extension.pop().unwrap();
        extension.push(tlv(0x24, &value));
        list[0] = tlv(0x30, &extension.concat());
        tlv(0xA3, &tlv(0x30, &list.concat()))
    });
    let mut scratch = vec![0u8; bouncycastle_pkix::asn1::definite_len(segmented.len())];
    check_tsa_certificate(&Certificate::from_ber(&segmented, &mut scratch).unwrap()).unwrap();
    let token = token::<SHA256>(&original, &info(), false);
    let token = TimeStampToken::from_ber(&token, &mut []).unwrap();
    let provider = KeyVerifierProvider::new(&original.pk);
    assert!(matches!(token.verify(&segmented, &provider), Err(TSPError::ASN1(_))));
    assert!(matches!(token.verify_by_certificate(&segmented), Err(TSPError::ASN1(_))));
}
