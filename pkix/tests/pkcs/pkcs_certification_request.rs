//! PKCS #10 certification requests (RFC 2986): requests OpenSSL 3.0 wrote
//! (`openssl req -new -key <P-256 key>`, the first with `-addext subjectAltName=..` and
//! `-addext keyUsage=critical,digitalSignature`) are read and verified, the builder writes the
//! same request information, and what must be refused is.
#![cfg(all(feature = "alloc", feature = "ecdsa"))]

use bouncycastle_core::traits::{KeyPairGenerator, PublicKey};
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::{ECDSAPrivateKey, ECDSAPublicKey};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{
    Config, OID, OctetString, PrintableString, SetOf, SliceReader, Tolerance, Tolerances,
    UTF8String, encode_to_slice, oid,
};
use bouncycastle_pkix::operator::{AnyKeyVerifierProvider, KeySigner, KeyVerifierProvider};
use bouncycastle_pkix::pem::{self, label};
use bouncycastle_pkix::pkcs::{
    AttributesBuilder, CertificationRequest, CertificationRequestBuilder, ID_EXTENSION_REQUEST,
    extension_request_attribute,
};
use bouncycastle_pkix::x509::algorithms::ec_subject_public_key_info;
use bouncycastle_pkix::x509::{
    Attribute, AttributeTypeAndValue, AttributeValue, Extension, Extensions, KeyUsage, Name,
    oid as x509_oid,
};
use bouncycastle_rng::DefaultRNG;

const OPENSSL_WITH_EXTENSIONS: &str = "\
-----BEGIN CERTIFICATE REQUEST-----
MIIBOTCB4QIBADA1MQswCQYDVQQGEwJBVTEQMA4GA1UECgwHRXhhbXBsZTEUMBIG
A1UEAwwLZXhhbXBsZS5vcmcwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAASfpsDz
9T+rx0p1iOZ01htnTB+vvGBYJwf69ApFNp+IvAeIPuV/tmxuANH2rV3pLyAW5QIF
xZs6oi8ZXWBhRY0WoEowSAYJKoZIhvcNAQkOMTswOTAnBgNVHREEIDAeggtleGFt
cGxlLm9yZ4IPd3d3LmV4YW1wbGUub3JnMA4GA1UdDwEB/wQEAwIHgDAKBggqhkjO
PQQDAgNHADBEAiASDZ7iVSjtYpgylI9TYTmYN8X4uwFuOdOZzkVfDXCWOAIgbFLA
j2cIwQx3f2irGk495yO5YF7Tixw8bwdpslOkMn8=
-----END CERTIFICATE REQUEST-----
";

const OPENSSL_PLAIN: &str = "\
-----BEGIN CERTIFICATE REQUEST-----
MIHLMHICAQAwEDEOMAwGA1UEAwwFcGxhaW4wWTATBgcqhkjOPQIBBggqhkjOPQMB
BwNCAASfpsDz9T+rx0p1iOZ01htnTB+vvGBYJwf69ApFNp+IvAeIPuV/tmxuANH2
rV3pLyAW5QIFxZs6oi8ZXWBhRY0WoAAwCgYIKoZIzj0EAwIDSQAwRgIhANZ0chQi
3s1VeAgAL457wD/OFxGNdGxuqCpi/pTPiyLSAiEA900qVdMmgtsME7pKUF+07KMC
N3+FcCcxXbszyu66WY8=
-----END CERTIFICATE REQUEST-----
";

/// `GeneralNames` with `dNSName` example.org and www.example.org, as OpenSSL encoded it.
const SUBJECT_ALT_NAME: [u8; 32] = [
    0x30, 0x1E, 0x82, 0x0B, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'o', b'r', b'g', 0x82,
    0x0F, b'w', b'w', b'w', b'.', b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'o', b'r', b'g',
];

fn der(text: &str) -> Vec<u8> {
    let block = pem::parse(text.as_bytes()).unwrap();
    assert_eq!(block.label(), label::CERTIFICATE_REQUEST);
    let mut out = vec![0u8; block.decoded_max_len()];
    let len = block.decode_out(&mut out).unwrap();
    out.truncate(len);
    out
}

fn key_of(request: &CertificationRequest<'_>) -> ECDSAPublicKey<P256, SHA256> {
    let point = request.info().subject_pk_info.subject_public_key.data();
    ECDSAPublicKey::<P256, SHA256>::from_bytes(point).unwrap()
}

fn attribute<'a>(
    r#type: bouncycastle_pkix::asn1::OID<'a>,
    value: AttributeValue<'a>,
) -> [AttributeTypeAndValue<'a>; 1] {
    [AttributeTypeAndValue { r#type, value }]
}

#[test]
fn openssl_requests_are_read_and_verify_under_their_own_key() {
    let plain = der(OPENSSL_PLAIN);
    let request = CertificationRequest::from_der(&plain).unwrap();
    assert_eq!(request.info().version, 0);
    assert_eq!(request.info().subject.len(), 1);
    assert_eq!(request.info().attributes().count(), 0);
    assert!(request.info().extension_request().unwrap().is_none());
    assert_eq!(request.signature_algorithm.algorithm, x509_oid::ECDSA_WITH_SHA256);
    request.verify_signature(&KeyVerifierProvider::new(&key_of(&request))).unwrap();

    let with_extensions = der(OPENSSL_WITH_EXTENSIONS);
    let request = CertificationRequest::from_der(&with_extensions).unwrap();
    assert_eq!(request.info().subject.len(), 3);
    let attributes: Vec<_> = request.info().attributes().map(|a| a.unwrap()).collect();
    assert_eq!(attributes.len(), 1);
    assert_eq!(attributes[0].r#type, ID_EXTENSION_REQUEST);
    let extensions = request.info().extension_request().unwrap().unwrap();
    assert_eq!(extensions.len(), 2);
    let san = extensions.get(&oid!("2.5.29.17")).unwrap().unwrap();
    assert_eq!((san.critical, san.extn_value.as_bytes()), (false, &SUBJECT_ALT_NAME[..]));
    let key_usage = extensions.key_usage().unwrap().unwrap();
    assert_eq!(key_usage.bits(), KeyUsage::digitalSignature);
    request.verify_signature(&KeyVerifierProvider::new(&key_of(&request))).unwrap();
}

/// The builder, given what the OpenSSL request holds, writes the same request information
/// octet for octet; the signature, being ECDSA's, is another and verifies.
#[test]
fn the_builder_writes_the_request_information_openssl_wrote() {
    let openssl = der(OPENSSL_WITH_EXTENSIONS);
    let openssl = CertificationRequest::from_der(&openssl).unwrap();
    let point = openssl.info().subject_pk_info.subject_public_key.data();

    let c = attribute(
        x509_oid::ID_AT_COUNTRY_NAME,
        AttributeValue::PrintableString(PrintableString::new("AU").unwrap()),
    );
    let o = attribute(
        x509_oid::ID_AT_ORGANIZATION_NAME,
        AttributeValue::UTF8String(UTF8String::new("Example")),
    );
    let cn = attribute(
        x509_oid::ID_AT_COMMON_NAME,
        AttributeValue::UTF8String(UTF8String::new("example.org")),
    );
    let mut name_scratch = [0u8; 128];
    let subject = Name::from_rdns(&[&c, &o, &cn], &mut name_scratch).unwrap();

    let (mut bits, mut usage_scratch) = ([0u8; 2], [0u8; 8]);
    let key_usage = KeyUsage::from_bits(KeyUsage::digitalSignature, &mut bits).unwrap();
    let requested = [
        Extension::new(oid!("2.5.29.17"), false, &SUBJECT_ALT_NAME),
        key_usage.to_extension(true, &mut usage_scratch).unwrap(),
    ];
    let mut extensions_scratch = [0u8; 128];
    let extensions = Extensions::from_slice(&requested, &mut extensions_scratch).unwrap();
    let mut attribute_scratch = [0u8; 128];
    let attributes = [extension_request_attribute(&extensions, &mut attribute_scratch).unwrap()];

    // The key is not OpenSSL's private key, which is not here: the request is signed by
    // another, and only the request information is compared.
    let mut rng = DefaultRNG::default();
    let (_, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    let mut out = [0u8; 512];
    let len = CertificationRequestBuilder::new(
        subject.clone(),
        ec_subject_public_key_info::<P256>(point).unwrap(),
    )
    .with_attributes(SetOf::from_slice(&attributes))
    .sign_out(KeySigner::new(&sk, &mut rng).unwrap(), &mut out)
    .unwrap();
    let request = CertificationRequest::from_der(&out[..len]).unwrap();
    assert_eq!(request.info_raw(), openssl.info_raw());

    // The builder's own step writes the same attributes, into a scratch of exactly their
    // length and no shorter.
    let attributes_len = {
        let mut all = [0u8; 256];
        encode_to_slice(&SetOf::from_slice(&attributes), &mut all).unwrap().len()
    };
    let build = |scratch: &mut [u8], out: &mut [u8]| {
        let spki = ec_subject_public_key_info::<P256>(point).unwrap();
        CertificationRequestBuilder::new(subject.clone(), spki)
            .with_extension_request(&extensions, scratch)?
            .sign_out(KeySigner::new(&sk, &mut DefaultRNG::default()).unwrap(), out)
    };
    let mut by_step = [0u8; 512];
    let len = build(&mut vec![0u8; attributes_len], &mut by_step).unwrap();
    let by_step = CertificationRequest::from_der(&by_step[..len]).unwrap();
    assert_eq!(by_step.info_raw(), openssl.info_raw());
    // And into a `Vec` that starts empty.
    let (mut grown, mut by_vec) = (Vec::new(), [0u8; 512]);
    let len = CertificationRequestBuilder::new(
        subject.clone(),
        ec_subject_public_key_info::<P256>(point).unwrap(),
    )
    .with_extension_request_vec_backed(&extensions, &mut grown)
    .unwrap()
    .sign_out(KeySigner::new(&sk, &mut DefaultRNG::default()).unwrap(), &mut by_vec)
    .unwrap();
    let by_vec = CertificationRequest::from_der(&by_vec[..len]).unwrap();
    assert_eq!(by_vec.info_raw(), openssl.info_raw());
    assert!(matches!(
        build(&mut vec![0u8; attributes_len - 1], &mut [0u8; 512]),
        Err(PKIXError::ASN1(_))
    ));
    assert_eq!(request.signature_algorithm, openssl.signature_algorithm);
    // Signed by another key than the one it names, it is not a proof of possession.
    let error = request.verify_signature(&KeyVerifierProvider::new(&key_of(&request)));
    assert!(matches!(error, Err(PKIXError::Signature(_))));
}

#[test]
fn a_built_request_verifies_and_a_changed_one_does_not() {
    let mut rng = DefaultRNG::default();
    let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    let point = pk.encode();
    let cn = attribute(
        x509_oid::ID_AT_COMMON_NAME,
        AttributeValue::UTF8String(UTF8String::new("device 17")),
    );
    let mut name_scratch = [0u8; 64];
    let subject = Name::from_rdns(&[&cn], &mut name_scratch).unwrap();
    let builder = CertificationRequestBuilder::new(
        subject,
        ec_subject_public_key_info::<P256>(&point).unwrap(),
    );

    let mut out = [0xFFu8; 512];
    let len = builder.clone().sign_out(KeySigner::new(&sk, &mut rng).unwrap(), &mut out).unwrap();
    let request = CertificationRequest::from_der(&out[..len]).unwrap();
    // No attributes is an empty set, present: `[0]` of length zero after the key.
    assert_eq!(request.info().attributes().count(), 0);
    assert!(request.info_raw().ends_with(&[0xA0, 0x00]));
    let provider = KeyVerifierProvider::new(&pk);
    request.verify_signature(&provider).unwrap();

    // A changed subject does not verify.
    let mut changed = out[..len].to_vec();
    let at = changed.windows(9).position(|w| w == b"device 17").unwrap();
    changed[at + 8] = b'8';
    let request = CertificationRequest::from_der(&changed).unwrap();
    assert!(matches!(request.verify_signature(&provider), Err(PKIXError::Signature(_))));

    // A version other than v1 is refused: the INTEGER after the two SEQUENCE headers.
    let mut versioned = out[..len].to_vec();
    let at = versioned.windows(3).position(|w| w == [0x02, 0x01, 0x00]).unwrap();
    versioned[at + 2] = 0x01;
    assert!(matches!(CertificationRequest::from_der(&versioned), Err(PKIXError::ASN1(_))));

    // Trailing bytes are refused.
    let mut trailing = out[..len].to_vec();
    trailing.push(0);
    assert!(CertificationRequest::from_der(&trailing).is_err());

    // A buffer without the working space is refused and left zeroized.
    let mut short = vec![0xFFu8; len];
    assert!(builder.sign_out(KeySigner::new(&sk, &mut rng).unwrap(), &mut short).is_err());
    assert!(short.iter().all(|b| *b == 0));
}

#[test]
fn a_repeated_or_many_valued_extension_request_is_refused() {
    let mut rng = DefaultRNG::default();
    let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    let point = pk.encode();
    let cn = attribute(
        x509_oid::ID_AT_COMMON_NAME,
        AttributeValue::UTF8String(UTF8String::new("twice")),
    );
    let mut name_scratch = [0u8; 64];
    let subject = Name::from_rdns(&[&cn], &mut name_scratch).unwrap();
    let requested = [Extension::new(oid!("2.5.29.17"), false, &SUBJECT_ALT_NAME)];
    let mut extensions_scratch = [0u8; 128];
    let extensions = Extensions::from_slice(&requested, &mut extensions_scratch).unwrap();
    let (mut first, mut second) = ([0u8; 128], [0u8; 128]);
    let attributes = [
        extension_request_attribute(&extensions, &mut first).unwrap(),
        extension_request_attribute(&extensions, &mut second).unwrap(),
    ];
    let mut out = [0u8; 512];
    let len = CertificationRequestBuilder::new(
        subject,
        ec_subject_public_key_info::<P256>(&point).unwrap(),
    )
    .with_attributes(SetOf::from_slice(&attributes))
    .sign_out(KeySigner::new(&sk, &mut rng).unwrap(), &mut out)
    .unwrap();
    let request = CertificationRequest::from_der(&out[..len]).unwrap();
    assert_eq!(request.info().attributes().count(), 2);
    assert!(matches!(request.info().extension_request(), Err(PKIXError::ASN1(_))));

    // An attribute with no values is refused: "at least one value is required". This is
    // extensionRequest with an empty SET.
    let empty =
        [0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x0E, 0x31, 0x00];
    let mut reader = SliceReader::new(&empty, &Config::DER);
    assert!(reader.read::<Attribute<'_>>().is_err());

    // A scratch too small for the attribute is refused.
    let mut tiny = [0u8; 16];
    assert!(extension_request_attribute(&extensions, &mut tiny).is_err());
}

/// One TLV at the front of `der`, its contents, and what follows it.
fn tlv(der: &[u8]) -> (&[u8], &[u8], &[u8]) {
    let (header, len) = match der[1] {
        n if n < 0x80 => (2, usize::from(n)),
        0x81 => (3, usize::from(der[2])),
        0x82 => (4, usize::from(der[2]) << 8 | usize::from(der[3])),
        other => panic!("length octet {other:02x}"),
    };
    (&der[..header + len], &der[header..header + len], &der[header + len..])
}

/// A request whose attributes are not in order is verified with them in order, which is
/// what was signed: they are a SET OF under an IMPLICIT tag.
#[test]
fn attributes_out_of_order_verify_in_order() {
    let mut rng = DefaultRNG::default();
    let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    let point = pk.encode();
    let cn =
        attribute(x509_oid::ID_AT_COMMON_NAME, AttributeValue::UTF8String(UTF8String::new("two")));
    let mut name_scratch = [0u8; 64];
    let subject = Name::from_rdns(&[&cn], &mut name_scratch).unwrap();
    let alt_name = [Extension::new(oid!("2.5.29.17"), false, &SUBJECT_ALT_NAME)];
    let key_usage = [Extension::new(oid!("2.5.29.15"), true, &[0x03, 0x02, 0x07, 0x80])];
    let (mut a, mut b) = ([0u8; 128], [0u8; 128]);
    let alt_name = Extensions::from_slice(&alt_name, &mut a).unwrap();
    let key_usage = Extensions::from_slice(&key_usage, &mut b).unwrap();
    let (mut first, mut second) = ([0u8; 128], [0u8; 128]);
    let attributes = [
        extension_request_attribute(&key_usage, &mut first).unwrap(),
        extension_request_attribute(&alt_name, &mut second).unwrap(),
    ];
    let mut out = [0u8; 512];
    let len = CertificationRequestBuilder::new(
        subject,
        ec_subject_public_key_info::<P256>(&point).unwrap(),
    )
    .with_attributes(SetOf::from_slice(&attributes))
    .sign_out(KeySigner::new(&sk, &mut rng).unwrap(), &mut out)
    .unwrap();
    let der = &out[..len];
    let provider = KeyVerifierProvider::new(&pk);
    CertificationRequest::from_der(der).unwrap().verify_signature(&provider).unwrap();

    // The two attributes, the last member of the request information, the other way round.
    let (_, request, _) = tlv(der);
    let (_, info, _) = tlv(request);
    let mut members = info;
    for _ in 0..3 {
        members = tlv(members).2;
    }
    let (_, both, after) = tlv(members);
    assert!(after.is_empty());
    let (one, _, rest) = tlv(both);
    let (two, _, none) = tlv(rest);
    assert!(none.is_empty());
    assert_ne!(one.len(), two.len());
    let at = der.windows(both.len()).position(|w| w == both).unwrap();
    let mut swapped = der.to_vec();
    swapped[at..at + both.len()].copy_from_slice(&[two, one].concat());

    assert!(CertificationRequest::from_der(&swapped).is_err());
    let unsorted = Config::BER.with_tolerances(Tolerances::NONE.with(Tolerance::UnsortedSetOf));
    let read = CertificationRequest::from_ber_with(&swapped, &unsorted).unwrap();
    assert_eq!(read.info().attributes().count(), 2);
    read.verify_signature(&provider).unwrap();
    // A changed octet of an attribute is still seen.
    let mut changed = swapped.clone();
    changed[at + both.len() - 1] ^= 0x80;
    let read = CertificationRequest::from_ber_with(&changed, &unsorted).unwrap();
    assert!(matches!(read.verify_signature(&provider), Err(PKIXError::Signature(_))));
}

/// The proof of possession is a signature by the key the request has in it.
#[test]
fn proof_of_possession() {
    let from_spki = AnyKeyVerifierProvider::from_spki;
    let [with_extensions, plain] = [der(OPENSSL_WITH_EXTENSIONS), der(OPENSSL_PLAIN)];
    for request in [&with_extensions, &plain] {
        let request = CertificationRequest::from_der(request).unwrap();
        assert_eq!(request.verify_proof_of_possession(from_spki), Ok(()));
        // The key given is the request's, and what it is refused for is the error.
        let refused = request.verify_proof_of_possession(|key| {
            assert_eq!(*key, request.info().subject_pk_info);
            Err::<AnyKeyVerifierProvider, _>(PKIXError::NotAcceptedByPolicy)
        });
        assert_eq!(refused, Err(PKIXError::NotAcceptedByPolicy));
    }

    // The same name for another key: whoever made it does not have that key.
    let (pk, _) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut DefaultRNG::default()).unwrap();
    let mut other = plain.clone();
    let at = plain.windows(2).position(|w| w == [0x00, 0x04]).unwrap() + 1;
    other[at..at + 65].copy_from_slice(&pk.encode());
    let other = CertificationRequest::from_der(&other).unwrap();
    let refused = other.verify_proof_of_possession(from_spki);
    assert!(matches!(refused, Err(PKIXError::Signature(_))), "{refused:?}");
}

/// The attributes come out in DER's order whatever order they are added in, as `sort_der_set_of`
/// has them, in a slice and in a `Vec`, and go into a request that DER's rules read.
#[test]
fn attributes_builder() {
    let ids = [oid!("1.2.840.113549.1.9.7"), oid!("1.2.3"), oid!("1.2.840.113549.1.9.8")];
    // One value of more than 127 octets and one of more than 255, for the longer headers.
    let values = ["short".to_string(), "v".repeat(130), "w".repeat(300)];
    let key_usage = [Extension {
        extn_id: x509_oid::ID_CE_KEY_USAGE,
        critical: true,
        extn_value: OctetString::new(&[3, 2, 7, 0x80]),
    }];
    let extensions = Extensions(bouncycastle_pkix::asn1::SequenceOf::from_slice(&key_usage));
    fn add<'s>(
        builder: AttributesBuilder<'s>,
        (id, value): (&OID<'static>, &str),
        extensions: &Extensions<'_>,
    ) -> AttributesBuilder<'s> {
        match value {
            "" => builder.with_extension_request(extensions),
            value => builder.with_value(id.clone(), &UTF8String::new(value)),
        }
    }
    // The fourth is the extension request.
    let parts = [
        (&ids[0], values[0].as_str()),
        (&ids[1], values[1].as_str()),
        (&ids[2], values[2].as_str()),
        (&ids[0], ""),
    ];
    let mut first: Option<Vec<u8>> = None;
    for order in [[0, 1, 2, 3], [3, 2, 1, 0], [2, 0, 3, 1], [1, 3, 0, 2]] {
        let (mut slice, mut grown) = ([0u8; 640], Vec::new());
        let (mut fixed, mut growing) =
            (AttributesBuilder::new(&mut slice), AttributesBuilder::new_vec_backed(&mut grown));
        for which in order {
            (fixed, growing) =
                (add(fixed, parts[which], &extensions), add(growing, parts[which], &extensions));
        }
        let (fixed, growing) = (fixed.finish().unwrap(), growing.finish().unwrap());
        assert_eq!(fixed.len(), 4);
        let mut out = [0u8; 640];
        let der = encode_to_slice(&fixed, &mut out).unwrap().to_vec();
        assert_eq!(encode_to_slice(&growing, &mut out).unwrap(), der);
        assert_eq!(*first.get_or_insert(der.clone()), der);

        // The octets are those of the values put in order by `sort_der_set_of`.
        let mut sorted: Vec<Attribute<'_>> = fixed.iter().map(Result::unwrap).collect();
        sorted.reverse();
        bouncycastle_pkix::asn1::sort_der_set_of(&mut sorted, &mut [0u8; 1024]).unwrap();
        assert_eq!(encode_to_slice(&SetOf::from_slice(&sorted), &mut out).unwrap(), der);

        // A space that is one octet too short, at the last attribute or at the header, is refused.
        for len in [0, 10, der.len() - 5, der.len() - 1] {
            let mut short = vec![0u8; len];
            let mut builder = AttributesBuilder::new(&mut short);
            for which in order {
                builder = add(builder, parts[which], &extensions);
            }
            assert!(matches!(builder.finish(), Err(PKIXError::ASN1(_))));
        }
        let mut exact = vec![0u8; der.len()];
        let mut builder = AttributesBuilder::new(&mut exact);
        for which in order {
            builder = add(builder, parts[which], &extensions);
        }
        builder.finish().unwrap();
    }

    let (pk, sk): (ECDSAPublicKey<P256, SHA256>, _) =
        ECDSAPrivateKey::<P256, SHA256>::generate(&mut DefaultRNG::default()).unwrap();
    let point = pk.encode();
    let mut scratch = Vec::new();
    let attributes = AttributesBuilder::new_vec_backed(&mut scratch)
        .with_extension_request(&extensions)
        .with_value(ids[1].clone(), &UTF8String::new("other"))
        .finish()
        .unwrap();
    let request = CertificationRequestBuilder::new(
        Name(bouncycastle_pkix::asn1::SequenceOf::from_slice(&[])),
        ec_subject_public_key_info::<P256>(&point).unwrap(),
    )
    .with_attributes(attributes)
    .sign(KeySigner::new(&sk, &mut DefaultRNG::default()).unwrap())
    .unwrap();
    let request = CertificationRequest::from_der(&request).unwrap();
    request.verify_proof_of_possession(AnyKeyVerifierProvider::from_spki).unwrap();
    assert_eq!(request.info().extension_request().unwrap(), Some(extensions));
    assert_eq!(request.info().attributes().count(), 2);

    // A second of one type, next to the first or not, is none to be written.
    for other in [false, true] {
        let mut builder = AttributesBuilder::new_vec_backed(&mut scratch)
            .with_value(ids[0].clone(), &UTF8String::new("one"));
        if other {
            builder = builder.with_value(ids[2].clone(), &UTF8String::new("between"));
        }
        let twice = builder.with_value(ids[0].clone(), &UTF8String::new("another")).finish();
        assert!(matches!(twice, Err(PKIXError::InvalidForCreation(_))));
    }

    // None is an empty set.
    assert_eq!(AttributesBuilder::new(&mut [0; 2]).finish().unwrap().len(), 0);
}
