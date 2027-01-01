//! A certificate checked against a server's name (RFC 9525 Section 6): DNS names with and
//! without a wildcard, IP addresses, and what is refused as a name to look for.
#![cfg(all(feature = "ecdsa", feature = "std"))]

use core::net::IpAddr;

use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::ECDSAPrivateKey;
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{IA5String, Int, OctetString, oid};
use bouncycastle_pkix::operator::KeySigner;
use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
use bouncycastle_pkix::x509::{
    Certificate, CertificateBuilder, DNSName, Extension, ExtensionsBuilder, GeneralName,
    GeneralNames, NameBuilder, ServerName, Time, Validity,
};
use bouncycastle_rng::DefaultRNG;

/// A self-signed certificate with the common name `cn` and, if any are given, `names` as its
/// subjectAltName.
fn certificate(cn: &str, names: &[GeneralName<'_>]) -> Vec<u8> {
    let mut rng = DefaultRNG::default();
    let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    let mut spki_scratch = [0u8; 65];
    let mut name_scratch = [0u8; 128];
    let name = NameBuilder::new(&mut name_scratch).with_common_name(cn).finish().unwrap();
    let validity = Validity::new(
        Time::new(2026, 1, 1, 0, 0, 0).unwrap(),
        Time::new(2036, 1, 1, 0, 0, 0).unwrap(),
    );
    let mut builder = CertificateBuilder::self_signed(
        Int::new(&[0x01]).unwrap(),
        name,
        validity,
        pk.to_spki(&mut spki_scratch).unwrap(),
    );
    let mut extensions_scratch = [0u8; 512];
    if !names.is_empty() {
        let extensions = ExtensionsBuilder::new(&mut extensions_scratch)
            .with_subject_alt_name(false, &GeneralNames::from_slice(names))
            .finish()
            .unwrap();
        builder = builder.with_extensions(extensions);
    }
    builder.sign(KeySigner::new(&sk, &mut rng).unwrap()).unwrap()
}

fn dns(name: &str) -> GeneralName<'_> {
    GeneralName::DNSName(IA5String::new(name).unwrap())
}

fn ip(octets: &[u8]) -> GeneralName<'_> {
    GeneralName::IPAddress(OctetString::new(octets))
}

/// Whether the certificate with `names` is `reference`'s.
fn named(names: &[GeneralName<'_>], reference: &str) -> bool {
    let der = certificate("www.example.com", names);
    let certificate = Certificate::from_der(&der).unwrap();
    match certificate.verify_server_name(&ServerName::new(reference).unwrap()) {
        Ok(()) => true,
        Err(PKIXError::ServerNameMismatch) => false,
        Err(e) => panic!("{e:?}"),
    }
}

#[test]
fn a_dns_name_is_matched_label_by_label_without_regard_to_case() {
    let names = [dns("mail.example.net"), dns("WWW.Example.COM")];
    assert!(named(&names, "www.example.com"));
    assert!(named(&names, "WWW.EXAMPLE.COM"));
    assert!(named(&names, "www.example.com."));
    assert!(named(&names, "mail.example.net"));
    assert!(named(&[dns("www.example.com.")], "www.example.com"));
    for other in ["example.com", "a.www.example.com", "wwww.example.com", "www.example.org"] {
        assert!(!named(&names, other), "{other}");
    }
    // An internationalized name is compared as its A-labels.
    assert!(named(&[dns("xn--bcher-kva.example")], "XN--BCHER-KVA.example"));
}

/// "The Common Name RDN MUST NOT be used to identify a service" (RFC 9525 Section 2).
#[test]
fn the_common_name_is_not_looked_at() {
    assert!(!named(&[], "www.example.com"));
    assert!(!named(&[dns("other.example.com")], "www.example.com"));
    assert!(!named(&[ip(&[192, 0, 2, 1])], "www.example.com"));
}

#[test]
fn a_wildcard_is_the_whole_leftmost_label_and_stands_for_one_label() {
    let names = [dns("*.example.com")];
    assert!(named(&names, "www.example.com"));
    assert!(named(&names, "MAIL.example.com"));
    assert!(named(&[dns("*.example.com.")], "www.example.com"));
    // A wildcard above a single label, and a single-label reference under any wildcard.
    assert!(named(&[dns("*.com")], "example.com"));
    assert!(!named(&[dns("*.com")], "com"));
    assert!(!named(&names, "localhost"));
    // "A wildcard in a presented identifier can only match one label".
    assert!(!named(&names, "example.com"));
    assert!(!named(&names, "a.b.example.com"));
    assert!(!named(&names, "www.example.org"));
    // A presented name with a wildcard anywhere else "is invalid and MUST be ignored".
    for invalid in ["w*.example.com", "*w.example.com", "www.*.com", "*.*.example.com", "*", "*."] {
        for reference in ["www.example.com", "w.example.com", "www.w.com", "a.b.example.com"] {
            assert!(!named(&[dns(invalid)], reference), "{invalid} as {reference}");
        }
    }
    // A wildcard's own text is not a name to look for, so it cannot match itself.
    assert!(matches!(ServerName::new("*.example.com"), Err(PKIXError::InvalidServerName(_))));
}

#[test]
fn a_presented_name_that_is_not_a_dns_name_is_ignored() {
    for invalid in ["", ".", "www..example.com", "-www.example.com", "www.exa mple.com"] {
        assert!(!named(&[dns(invalid)], "www.example.com"), "{invalid:?}");
    }
    // Nor is one that ends in a number, which is an address's text.
    for numeric in ["127.1", "0x7f.0.0.1", "www.example.123", "*.0.2.7"] {
        for reference in ["www.example.com", "localhost"] {
            assert!(!named(&[dns(numeric)], reference), "{numeric} as {reference}");
        }
    }
    // One beside a name that matches does not spoil it.
    assert!(named(&[dns("www..example.com"), dns("www.example.com")], "www.example.com"));
}

#[test]
fn an_address_is_matched_octet_for_octet_against_the_addresses() {
    let v6 = [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let names = [dns("192.0.2.1"), ip(&[192, 0, 2, 7]), ip(&v6)];
    assert!(named(&names, "192.0.2.7"));
    assert!(named(&names, "2001:db8::1"));
    assert!(named(&names, "2001:0DB8:0:0:0:0:0:1"));
    // Not against a dNSName that spells an address, and not a part of one.
    assert!(!named(&names, "192.0.2.1"));
    assert!(!named(&names, "192.0.2.8"));
    assert!(!named(&names, "2001:db8::2"));
    // An IPv4 address is not its IPv4-mapped IPv6 form, nor a subnet with its mask.
    assert!(!named(&names, "::ffff:192.0.2.7"));
    assert!(!named(&[ip(&[192, 0, 2, 7, 255, 255, 255, 255])], "192.0.2.7"));
    assert_eq!(
        ServerName::new("192.0.2.7").unwrap(),
        ServerName::IP("192.0.2.7".parse::<IpAddr>().unwrap())
    );
}

#[test]
fn what_is_a_name_to_look_for() {
    let long_label = "a".repeat(63);
    let long_name = [long_label.as_str(); 3].join(".") + "." + &"b".repeat(61);
    assert_eq!(long_name.len(), 253);
    for name in
        ["localhost", "a.b", "3com.example", "a-b.example", "1.2.3.example", "a.0xg", &long_name]
    {
        assert_eq!(DNSName::new(name).unwrap().as_str(), name);
    }
    assert_eq!(DNSName::new("example.com.").unwrap().as_str(), "example.com");

    let too_long_label = "a".repeat(64) + ".example";
    let too_long_name = long_name.clone() + "b";
    for name in [
        "", ".", "example..com", ".example.com", "example.com..", "-a.example", "a-.example",
        "a_b.example", "b\u{fc}cher.example", "*.example.com", "exa mple.com", "192.0.2.7",
        // The other spellings of an IPv4 address, and anything else that ends in a number.
        "127.1", "0x7f.0.0.1", "0177.0.0.1", "2130706433", "192.0.2.07", "1.2.3", "192.0.2.256",
        "example.123", "example.0x", "example.0X1f", &too_long_label, &too_long_name,
    ] {
        assert!(matches!(DNSName::new(name), Err(PKIXError::InvalidServerName(_))), "{name:?}");
    }
}

/// A name refused says why: its length first, then a wildcard, then its labels.
#[test]
fn a_refused_name_says_why() {
    const LENGTH: &str = "a DNS name of 1 to 253 characters";
    const WILDCARD: &str = "a wildcard is for a certificate's names, not the name looked for";
    const LABELS: &str = "labels of letters, digits and inner hyphens, 1 to 63 characters each";
    let long_with_wildcard = "*.".to_owned() + &["a".repeat(63).as_str(); 4].join(".");
    assert!(long_with_wildcard.len() > 253);
    for (name, reason) in [
        ("*.example.com", WILDCARD),
        ("a.*.example.com", WILDCARD),
        ("w*.example.com", WILDCARD),
        ("*", WILDCARD),
        ("*.", WILDCARD),
        ("example.*", WILDCARD),
        // A wildcard is reported ahead of what else is wrong with the labels.
        ("*.under_score.example.com", WILDCARD),
        ("under_score.example.com", LABELS),
        ("-x.example.com", LABELS),
        (long_with_wildcard.as_str(), LENGTH),
        ("", LENGTH),
    ] {
        assert_eq!(DNSName::new(name), Err(PKIXError::InvalidServerName(reason)), "{name:?}");
        assert_eq!(
            ServerName::new(name).map(|_| ()),
            Err(PKIXError::InvalidServerName(reason)),
            "{name:?}"
        );
    }
}

/// A certificate with no extensions, with extensions and no subjectAltName, and with one
/// that does not decode.
#[test]
fn a_certificate_without_a_usable_subject_alt_name() {
    let reference = ServerName::new("www.example.com").unwrap();
    let mut rng = DefaultRNG::default();
    let (pk, sk) = ECDSAPrivateKey::<P256, SHA256>::generate(&mut rng).unwrap();
    type Extend<'f> = &'f dyn for<'s> Fn(ExtensionsBuilder<'s>) -> ExtensionsBuilder<'s>;
    let with = |extensions: Option<Extend<'_>>| {
        let mut spki_scratch = [0u8; 65];
        let mut name_scratch = [0u8; 128];
        let name = NameBuilder::new(&mut name_scratch)
            .with_common_name("www.example.com")
            .finish()
            .unwrap();
        let validity = Validity::new(
            Time::new(2026, 1, 1, 0, 0, 0).unwrap(),
            Time::new(2036, 1, 1, 0, 0, 0).unwrap(),
        );
        let mut builder = CertificateBuilder::self_signed(
            Int::new(&[0x01]).unwrap(),
            name,
            validity,
            pk.to_spki(&mut spki_scratch).unwrap(),
        );
        let mut scratch = [0u8; 256];
        if let Some(extend) = extensions {
            let extensions = extend(ExtensionsBuilder::new(&mut scratch)).finish().unwrap();
            builder = builder.with_extensions(extensions);
        }
        builder.sign(KeySigner::new(&sk, &mut DefaultRNG::default()).unwrap()).unwrap()
    };
    let check = |der: &[u8]| Certificate::from_der(der).unwrap().verify_server_name(&reference);

    assert_eq!(check(&with(None)), Err(PKIXError::ServerNameMismatch));
    assert_eq!(
        check(&with(Some(&|e| e.with_key_usage(true, 0x80)))),
        Err(PKIXError::ServerNameMismatch)
    );
    // A subjectAltName whose value is an INTEGER.
    let not_names = Extension::new(oid!("2.5.29.17"), false, &[0x02, 0x01, 0x00]);
    assert!(matches!(
        check(&with(Some(&|e| e.with_extension(&not_names)))),
        Err(PKIXError::ASN1(_))
    ));
}
