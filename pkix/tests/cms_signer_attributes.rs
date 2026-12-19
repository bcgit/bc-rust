//! What a signer carries beside content-type and message-digest
//! (`SignerAttributes`): each attribute is read back from a message of the one-buffer
//! builder and of the stream writer, which verifies, and what the builder does not take
//! is refused.
#![cfg(all(feature = "ecdsa", feature = "std"))]

#[path = "cms_signer_common/mod.rs"]
mod common;

use bouncycastle_core::traits::HashOneShot;
use bouncycastle_digest::sha1::SHA1;
use bouncycastle_digest::sha2::{SHA256, SHA384};
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::{ECDSAPrivateKey, ECDSAPublicKey};
use bouncycastle_pkix::asn1::{Config, ErrorKind, GeneralizedTime, OID, OctetString, UTCTime, oid};
use bouncycastle_pkix::cms::{
    CMSError, ContentInfo, EncodedAttribute, SignedDataBuilder, SignerAttributes, SignerIdentifier,
    SignerInfo, oid as cms_oid,
};
use bouncycastle_pkix::operator::{ContentSigner, KeySigner, KeyVerifierProvider, WithDigest};
use bouncycastle_pkix::tsp::oid::{ID_AA_SIGNING_CERTIFICATE, ID_AA_SIGNING_CERTIFICATE_V2};
use bouncycastle_pkix::tsp::{SigningCertificate, SigningCertificateV2};
use bouncycastle_pkix::x509::{Certificate, Time};
use bouncycastle_rng::DefaultRNG;
use common::{CONTENT, built, ec_certificate, ec_key, streamed, streamed_in};

const CUSTOM: OID<'static> = oid!("1.3.6.1.4.1.99999.1");
const OTHER: OID<'static> = oid!("1.3.6.1.4.1.99999.2");
/// A UTF8String, `hi`.
const VALUE: &[u8] = &[0x0c, 0x02, b'h', b'i'];

type Key = ECDSAPrivateKey<P256, SHA256>;

fn key_signer(sk: &Key) -> impl ContentSigner + '_ {
    KeySigner::new(sk, &mut DefaultRNG::default()).unwrap()
}

/// Both builders' messages with `attributes` for a signer named by `sid`, each verified
/// with `pk` and its one signer handed to `check`.
fn each_message(
    pk: &ECDSAPublicKey<P256, SHA256>,
    sk: &Key,
    sid: &SignerIdentifier<'_>,
    attributes: &SignerAttributes<'_>,
    check: impl Fn(&SignerInfo<'_>),
) {
    let messages = [
        built(sid, key_signer(sk), attributes).unwrap(),
        streamed(sid, key_signer(sk), attributes).unwrap(),
    ];
    for message in &messages {
        let mut scratch = Vec::new();
        let info = ContentInfo::from_ber_vec_backed(message, &mut scratch).unwrap();
        let signed = info.signed_data().unwrap();
        assert_eq!(signed.content(), Some(CONTENT));
        let signer = signed.signers().next().unwrap().unwrap();
        signed.verify_signer(&signer, &KeyVerifierProvider::new(pk)).unwrap();
        // Section 5.3: "SignedAttributes MUST be DER encoded", the order of the set
        // included.
        assert!(signer.signed_attrs.as_ref().unwrap().is_der_form());
        check(&signer);
    }
}

fn sid() -> SignerIdentifier<'static> {
    SignerIdentifier::SubjectKeyIdentifier(OctetString::new(b"attribute-key"))
}

fn signed_types(signer: &SignerInfo<'_>) -> Vec<String> {
    let attributes = signer.signed_attrs.as_ref().unwrap();
    attributes.iter().map(|a| a.unwrap().attr_type.to_string()).collect()
}

#[test]
fn without_attributes_a_signer_has_the_three() {
    let (pk, sk) = ec_key();
    each_message(&pk, &sk, &sid(), &SignerAttributes::new(), |signer| {
        assert_eq!(signed_types(signer).len(), 3);
        assert!(signer.unsigned_attrs.is_none());
    });
    each_message(&pk, &sk, &sid(), &SignerAttributes::default(), |signer| {
        assert_eq!(signed_types(signer).len(), 3);
    });
}

#[test]
fn the_signing_time_is_read_back() {
    let (pk, sk) = ec_key();
    let time = Time::new(2026, 12, 14, 10, 30, 5).unwrap();
    let attributes = SignerAttributes::new().with_signing_time(time.clone());
    each_message(&pk, &sk, &sid(), &attributes, |signer| {
        let read = signer.signed_attrs.as_ref().unwrap();
        assert_eq!(read.signing_time().unwrap(), Some(time.clone()));
        assert_eq!(read.len(), 4);
    });
}

/// RFC 5652 Section 11.3: a year from 1950 to 2049 is a UTCTime and any other a
/// GeneralizedTime, whichever form the caller's value has, and without a fraction.
#[test]
fn the_signing_time_takes_the_form_its_year_requires() {
    let (pk, sk) = ec_key();
    let general = Time::GeneralTime(GeneralizedTime::new(2026, 12, 14, 10, 30, 5, 250).unwrap());
    let attributes = SignerAttributes::new().with_signing_time(general);
    each_message(&pk, &sk, &sid(), &attributes, |signer| {
        let read = signer.signed_attrs.as_ref().unwrap().signing_time().unwrap().unwrap();
        assert_eq!(read, Time::UTCTime(UTCTime::new(2026, 12, 14, 10, 30, 5).unwrap()));
    });
    // "Any dates with year values before 1950 or after 2049 MUST be encoded as
    // GeneralizedTime."
    let early = Time::new(1949, 12, 31, 23, 59, 59).unwrap();
    assert!(matches!(early, Time::GeneralTime(_)));
    let attributes = SignerAttributes::new().with_signing_time(early.clone());
    each_message(&pk, &sk, &sid(), &attributes, |signer| {
        let attributes = signer.signed_attrs.as_ref().unwrap();
        assert_eq!(attributes.signing_time().unwrap().unwrap(), early);
        let attribute = attributes.get(&cms_oid::ID_SIGNING_TIME).unwrap().unwrap();
        assert_eq!(attribute.single_value().unwrap().raw(), b"\x18\x0f19491231235959Z");
    });
    let first = Time::new(1950, 1, 1, 0, 0, 0).unwrap();
    assert!(matches!(first, Time::UTCTime(_)));
    let late = Time::new(2050, 1, 1, 0, 0, 0).unwrap();
    assert!(matches!(late, Time::GeneralTime(_)));
    let attributes = SignerAttributes::new().with_signing_time(late.clone());
    each_message(&pk, &sk, &sid(), &attributes, |signer| {
        let read = signer.signed_attrs.as_ref().unwrap().signing_time().unwrap().unwrap();
        assert_eq!(read, late);
    });
}

/// With the signer named by issuer and serial number the identifier is the hash alone,
/// signing-certificate-v2's under the signer's digest; SHA-256 is the default and is not
/// written.
#[test]
fn the_signing_certificate_is_identified_by_its_hash() {
    let (pk, sk) = ec_key();
    let der = ec_certificate(&pk, &sk);
    let certificate = Certificate::from_der(&der).unwrap();
    let sid = SignerIdentifier::from_certificate(&certificate);
    let attributes = SignerAttributes::new().with_signing_certificate(&certificate);
    each_message(&pk, &sk, &sid, &attributes, |signer| {
        let read = signer.signed_attrs.as_ref().unwrap();
        assert_eq!(read.len(), 4);
        assert!(read.get(&ID_AA_SIGNING_CERTIFICATE).unwrap().is_none());
        let attribute = read.get(&ID_AA_SIGNING_CERTIFICATE_V2).unwrap().unwrap();
        let value = attribute.single_value().unwrap();
        let signing: SigningCertificateV2<'_> = value.decode_as(&Config::DER).unwrap();
        let ids: Vec<_> = signing.certs.iter().map(|id| id.unwrap()).collect();
        assert_eq!(ids.len(), 1);
        assert_eq!(ids[0].cert_hash.as_bytes(), &SHA256::hash(&der)[..]);
        assert!(ids[0].issuer_serial.is_none());
        assert!(signing.policies.is_none());
        // The default hash algorithm is left out: SEQUENCE { SEQUENCE { SEQUENCE {
        // OCTET STRING of 32 } } }.
        assert_eq!(value.raw().len(), 2 + 2 + 2 + 2 + 32);
    });
}

/// Named by subject key identifier, the signer's issuer and serial number are in no
/// other place, so they are in the identifier (RFC 5035 Section 3); another digest is
/// named in it.
#[test]
fn the_signing_certificate_carries_issuer_and_serial_for_a_key_identifier() {
    let (pk, sk) = ec_key();
    let der = ec_certificate(&pk, &sk);
    let certificate = Certificate::from_der(&der).unwrap();
    let attributes = SignerAttributes::new().with_signing_certificate(&certificate);
    let sid = sid();
    let messages = [
        built(&sid, WithDigest::<SHA384, _>::new(key_signer(&sk)), &attributes).unwrap(),
        streamed(&sid, WithDigest::<SHA384, _>::new(key_signer(&sk)), &attributes).unwrap(),
    ];
    for message in &messages {
        let mut scratch = Vec::new();
        let info = ContentInfo::from_ber_vec_backed(message, &mut scratch).unwrap();
        let signed = info.signed_data().unwrap();
        let signer = signed.signers().next().unwrap().unwrap();
        let provider = WithDigest::<SHA384, _>::new(KeyVerifierProvider::new(&pk));
        signed.verify_signer(&signer, &provider).unwrap();
        let read = signer.signed_attrs.as_ref().unwrap();
        let attribute = read.get(&ID_AA_SIGNING_CERTIFICATE_V2).unwrap().unwrap();
        let value = attribute.single_value().unwrap();
        let signing: SigningCertificateV2<'_> = value.decode_as(&Config::DER).unwrap();
        let id = signing.certs.iter().next().unwrap().unwrap();
        assert_eq!(id.hash_algorithm.algorithm, oid!("2.16.840.1.101.3.4.2.2"));
        assert_eq!(id.cert_hash.as_bytes(), &SHA384::hash(&der)[..]);
        assert!(id.issuer_serial.as_ref().unwrap().names(&certificate));
    }
}

/// A signer's own signing-certificate attribute is taken when the builder was not asked
/// for one, and decodes as what it is.
#[test]
fn custom_attributes_are_read_back() {
    let (pk, sk) = ec_key();
    let long = [&[0x04, 0x82, 0x01, 0x90][..], &[0xA5; 400]].concat();
    let signed = [
        EncodedAttribute::new(OTHER, &long),
        EncodedAttribute::new(CUSTOM, VALUE),
        EncodedAttribute::new(
            cms_oid::ID_SIGNING_TIME,
            &[
                0x17, 0x0d, b'2', b'6', b'1', b'2', b'1', b'4', b'1', b'0', b'3', b'0', b'0', b'5',
                b'Z',
            ],
        ),
    ];
    let countersignature = [0x30, 0x00];
    let unsigned = [
        EncodedAttribute::new(OTHER, VALUE),
        EncodedAttribute::new(cms_oid::ID_COUNTERSIGNATURE, &countersignature),
        EncodedAttribute::new(CUSTOM, &long),
        EncodedAttribute::new(cms_oid::ID_COUNTERSIGNATURE, &countersignature),
    ];
    let attributes = SignerAttributes::new().with_signed(&signed).with_unsigned(&unsigned);
    each_message(&pk, &sk, &sid(), &attributes, |signer| {
        let read = signer.signed_attrs.as_ref().unwrap();
        assert_eq!(read.len(), 6);
        let custom = read.get(&CUSTOM).unwrap().unwrap();
        assert_eq!(custom.single_value().unwrap().raw(), VALUE);
        assert_eq!(read.get(&OTHER).unwrap().unwrap().single_value().unwrap().raw(), &long[..]);
        assert_eq!(read.signing_time().unwrap(), Some(Time::new(2026, 12, 14, 10, 30, 5).unwrap()));

        // The unsigned set is in DER order too, whatever order it was given in.
        let set = signer.unsigned_attrs.as_ref().unwrap();
        let read: Vec<_> = set.iter().map(|a| a.unwrap()).collect();
        assert_eq!(read.len(), 4);
        let mut encodings: Vec<Vec<u8>> = read
            .iter()
            .map(|a| [a.attr_type.as_bytes(), a.single_value().unwrap().raw()].concat())
            .collect();
        let as_written = encodings.clone();
        encodings.sort_by(|a, b| a.len().cmp(&b.len()).then(a.cmp(b)));
        assert_eq!(as_written, encodings);
        let custom = read.iter().find(|a| a.attr_type == CUSTOM).unwrap();
        assert_eq!(custom.single_value().unwrap().raw(), &long[..]);
    });
}

fn refused(attributes: &SignerAttributes<'_>) {
    let (_, sk) = ec_key();
    let sid = sid();
    assert_eq!(built(&sid, key_signer(&sk), attributes), Err(CMSError::RefusedAttribute));
    assert_eq!(streamed(&sid, key_signer(&sk), attributes), Err(CMSError::RefusedAttribute));
}

#[test]
fn attributes_the_builder_writes_are_refused_from_the_caller() {
    let (pk, sk) = ec_key();
    let der = ec_certificate(&pk, &sk);
    let certificate = Certificate::from_der(&der).unwrap();
    let time = Time::new(2026, 12, 14, 10, 30, 5).unwrap();
    let of = |ty: OID<'static>| [EncodedAttribute::new(ty, VALUE)];

    for ty in [cms_oid::ID_CONTENT_TYPE, cms_oid::ID_MESSAGE_DIGEST, cms_oid::ID_COUNTERSIGNATURE] {
        refused(&SignerAttributes::new().with_signed(&of(ty)));
    }
    refused(
        &SignerAttributes::new().with_signing_time(time).with_signed(&of(cms_oid::ID_SIGNING_TIME)),
    );
    for ty in [ID_AA_SIGNING_CERTIFICATE, ID_AA_SIGNING_CERTIFICATE_V2] {
        let list = of(ty);
        let attributes =
            SignerAttributes::new().with_signing_certificate(&certificate).with_signed(&list);
        refused(&attributes);
        // Without the builder's own, the caller's is taken.
        let (_, sk) = ec_key();
        built(&sid(), key_signer(&sk), &SignerAttributes::new().with_signed(&list)).unwrap();
    }
    // The same type twice in the signed set, wherever the two are.
    let twice = [
        EncodedAttribute::new(CUSTOM, VALUE),
        EncodedAttribute::new(OTHER, VALUE),
        EncodedAttribute::new(CUSTOM, &[0x05, 0x00]),
    ];
    refused(&SignerAttributes::new().with_signed(&twice));
    refused(&SignerAttributes::new().with_unsigned(&twice));
    // The same type in the two sets is two attributes.
    built(
        &sid(),
        key_signer(&sk),
        &SignerAttributes::new().with_signed(&twice[..2]).with_unsigned(&twice[1..]),
    )
    .unwrap();
}

/// RFC 5652 Sections 11.1 to 11.3 and RFC 5035 Sections 3 and 5: each "MUST NOT be an
/// unsigned attribute".
#[test]
fn signed_only_attributes_are_refused_as_unsigned() {
    for ty in [
        cms_oid::ID_CONTENT_TYPE,
        cms_oid::ID_MESSAGE_DIGEST,
        cms_oid::ID_SIGNING_TIME,
        ID_AA_SIGNING_CERTIFICATE,
        ID_AA_SIGNING_CERTIFICATE_V2,
    ] {
        let list = [EncodedAttribute::new(ty, VALUE)];
        refused(&SignerAttributes::new().with_unsigned(&list));
    }
}

#[test]
fn a_value_that_is_not_one_encoding_is_refused() {
    let (_, sk) = ec_key();
    for value in [&[][..], &[0x0c, 0x05, b'h'], &[0x05, 0x00, 0x05, 0x00]] {
        let list = [EncodedAttribute::new(CUSTOM, value)];
        for attributes in [
            SignerAttributes::new().with_signed(&list),
            SignerAttributes::new().with_unsigned(&list),
        ] {
            let result = built(&sid(), key_signer(&sk), &attributes);
            assert!(matches!(result, Err(CMSError::ASN1(_))), "{result:?}");
            let result = streamed(&sid(), key_signer(&sk), &attributes);
            assert!(matches!(result, Err(CMSError::ASN1(_))), "{result:?}");
        }
    }
}

#[test]
fn more_attributes_than_the_bound_are_refused() {
    let (pk, sk) = ec_key();
    let values: Vec<[u8; 3]> =
        (0..=SignerAttributes::MAX_ATTRIBUTES as u8).map(|i| [0x02, 0x01, i]).collect();
    let arcs: Vec<[u8; 9]> = (0..=SignerAttributes::MAX_ATTRIBUTES as u8)
        .map(|i| [0x2b, 6, 1, 4, 1, 0x86, 0x8d, 0x1f, i])
        .collect();
    let list: Vec<_> = arcs
        .iter()
        .zip(&values)
        .map(|(arcs, value)| EncodedAttribute::new(OID::new(arcs).unwrap(), value))
        .collect();
    assert_eq!(SignerAttributes::MAX_ATTRIBUTES, 8);
    let full = &list[..SignerAttributes::MAX_ATTRIBUTES];
    let der = ec_certificate(&pk, &sk);
    let certificate = Certificate::from_der(&der).unwrap();
    // The bound is on the caller's attributes: the builder's own are beside it.
    let attributes = SignerAttributes::new()
        .with_signing_time(Time::new(2026, 12, 14, 10, 30, 5).unwrap())
        .with_signing_certificate(&certificate)
        .with_signed(full)
        .with_unsigned(full);
    each_message(&pk, &sk, &sid(), &attributes, |signer| {
        assert_eq!(signer.signed_attrs.as_ref().unwrap().len(), 5 + 8);
        assert_eq!(signer.unsigned_attrs.as_ref().unwrap().len(), 8);
    });
    for attributes in
        [SignerAttributes::new().with_signed(&list), SignerAttributes::new().with_unsigned(&list)]
    {
        for result in [
            built(&sid(), key_signer(&sk), &attributes),
            streamed(&sid(), key_signer(&sk), &attributes),
        ] {
            let Err(CMSError::ASN1(e)) = result else { panic!("{result:?}") };
            assert_eq!(*e.kind(), ErrorKind::CapacityExceeded);
        }
    }
}

/// The working space is the caller's: an attribute is sorted in it, the certificate is
/// hashed in it, and a scratch too short for either is reported, with nothing left in
/// the stream writer's buffer.
#[test]
fn a_scratch_too_small_for_the_attributes_is_reported() {
    let (pk, sk) = ec_key();
    let long = [&[0x04, 0x82, 0x01, 0x90][..], &[0xA5; 400]].concat();
    let list = [EncodedAttribute::new(CUSTOM, &long)];
    let der = ec_certificate(&pk, &sk);
    let certificate = Certificate::from_der(&der).unwrap();
    let insufficient = |result: Result<(), CMSError>| {
        let Err(CMSError::ASN1(e)) = result else { panic!("{result:?}") };
        assert!(matches!(e.kind(), ErrorKind::InsufficientSize { .. }), "{e:?}");
    };
    for attributes in [
        SignerAttributes::new().with_signed(&list),
        SignerAttributes::new().with_unsigned(&list),
        SignerAttributes::new().with_signing_certificate(&certificate),
    ] {
        // Room for a signer without them, and no more.
        let mut scratch = [0u8; 360];
        let mut builder = SignedDataBuilder::new(CONTENT, &mut scratch);
        builder.add_signer(&sid(), key_signer(&sk)).unwrap();
        let mut scratch = [0u8; 360];
        let mut builder = SignedDataBuilder::new(CONTENT, &mut scratch);
        insufficient(builder.add_signer_with_attributes(&sid(), key_signer(&sk), &attributes));
        let mut scratch = [0u8; 1200];
        let mut builder = SignedDataBuilder::new(CONTENT, &mut scratch);
        builder.add_signer_with_attributes(&sid(), key_signer(&sk), &attributes).unwrap();

        streamed_in(&sid(), key_signer(&sk), &SignerAttributes::new(), 360).unwrap();
        insufficient(streamed_in(&sid(), key_signer(&sk), &attributes, 360).map(|_| ()));
        streamed_in(&sid(), key_signer(&sk), &attributes, 1200).unwrap();
    }
}

/// `SignedDataBuilder::new_vec_backed` lengthens its scratch to what the attributes
/// need: the caller sizes nothing.
#[test]
fn a_vec_backed_scratch_grows_for_the_attributes() {
    let (pk, sk) = ec_key();
    let long = [&[0x04, 0x82, 0x08, 0x00][..], &[0x5A; 2048]].concat();
    let list = [EncodedAttribute::new(CUSTOM, &long)];
    let der = ec_certificate(&pk, &sk);
    let certificate = Certificate::from_der(&der).unwrap();
    let attributes = SignerAttributes::new()
        .with_signing_certificate(&certificate)
        .with_signed(&list)
        .with_unsigned(&list);
    let message = built(&sid(), key_signer(&sk), &attributes).unwrap();
    let info = ContentInfo::from_ber(&message, &mut []).unwrap();
    let signed = info.signed_data().unwrap();
    let signer = signed.signers().next().unwrap().unwrap();
    signed.verify_signer(&signer, &KeyVerifierProvider::new(&pk)).unwrap();
}

/// RFC 5035 Section 2: "When the SHA-1 hash function is used, the SigningCertificate
/// attribute MUST be used." A signer whose digest is SHA-1 writes that form, the hash
/// alone when it is named by issuer and serial number and with them when it is named by
/// subject key identifier.
#[test]
fn a_sha_1_signer_writes_the_signing_certificate_attribute() {
    let (pk, sk) = ec_key();
    let der = ec_certificate(&pk, &sk);
    let certificate = Certificate::from_der(&der).unwrap();
    let attributes = SignerAttributes::new().with_signing_certificate(&certificate);
    let signer = || WithDigest::<SHA1, _>::new(key_signer(&sk));
    for (sid, named) in [(SignerIdentifier::from_certificate(&certificate), false), (sid(), true)] {
        let messages = [
            built(&sid, signer(), &attributes).unwrap(),
            streamed(&sid, signer(), &attributes).unwrap(),
        ];
        for message in &messages {
            let mut scratch = Vec::new();
            let info = ContentInfo::from_ber_vec_backed(message, &mut scratch).unwrap();
            let signed = info.signed_data().unwrap();
            let signer = signed.signers().next().unwrap().unwrap();
            assert_eq!(signer.digest_algorithm.algorithm, oid!("1.3.14.3.2.26"));
            let provider = WithDigest::<SHA1, _>::new(KeyVerifierProvider::new(&pk));
            signer.verify::<SHA1, _>(&cms_oid::ID_DATA, CONTENT, &provider).unwrap();
            let read = signer.signed_attrs.as_ref().unwrap();
            assert!(read.is_der_form());
            assert!(read.get(&ID_AA_SIGNING_CERTIFICATE_V2).unwrap().is_none());
            let attribute = read.get(&ID_AA_SIGNING_CERTIFICATE).unwrap().unwrap();
            let value = attribute.single_value().unwrap();
            let signing: SigningCertificate<'_> = value.decode_as(&Config::DER).unwrap();
            let ids: Vec<_> = signing.certs.iter().map(|id| id.unwrap()).collect();
            assert_eq!(ids.len(), 1);
            assert_eq!(ids[0].cert_hash.as_bytes(), &SHA1::hash(&der)[..]);
            assert!(signing.policies.is_none());
            match &ids[0].issuer_serial {
                Some(issuer_serial) => assert!(named && issuer_serial.names(&certificate)),
                None => assert!(!named),
            }
        }
    }
}

/// A signer whose digest is SHA-2 writes signing-certificate-v2 and not the SHA-1 form.
#[test]
fn sha_2_signers_write_the_v2_attribute() {
    let (pk, sk) = ec_key();
    let der = ec_certificate(&pk, &sk);
    let certificate = Certificate::from_der(&der).unwrap();
    let attributes = SignerAttributes::new().with_signing_certificate(&certificate);
    each_message(&pk, &sk, &sid(), &attributes, |signer| {
        let read = signer.signed_attrs.as_ref().unwrap();
        let v1: Option<SigningCertificate<'_>> = read
            .get(&ID_AA_SIGNING_CERTIFICATE)
            .unwrap()
            .map(|a| a.single_value().unwrap().decode_as(&Config::DER).unwrap());
        assert!(v1.is_none());
        assert!(read.get(&ID_AA_SIGNING_CERTIFICATE_V2).unwrap().is_some());
    });
}
