//! A certificate and those that issued it, found in a PKCS #12 file by friendly name.
#![cfg(all(feature = "pbe", feature = "ecdsa", feature = "alloc"))]

use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::{ECDSAPrivateKey, ECDSAPublicKey};
use bouncycastle_pkix::asn1::{ErrorKind, Int, OctetString};
use bouncycastle_pkix::operator::KeySigner;
use bouncycastle_pkix::operator::pbe::PBES2Encryptor;
use bouncycastle_pkix::pkcs::PrivateKeyInfo;
use bouncycastle_pkix::pkcs12::{
    BagAttributes, PFX, PFXBuilder, PKCS12_MAC, PKCS12Error, PKCS12Password, SafeContentsBuilder,
};
use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
use bouncycastle_pkix::x509::{
    AuthorityKeyIdentifier, Certificate, CertificateBuilder, ExtensionsBuilder, NameBuilder, Time,
    Validity,
};
use bouncycastle_rng::DefaultRNG;

type Key = ECDSAPrivateKey<P256, SHA256>;

struct Entity {
    name: &'static str,
    /// Its subject key identifier, and what certificates it issues name as their
    /// authority's; `None` for neither extension.
    key_id: Option<[u8; 4]>,
    pk: ECDSAPublicKey<P256, SHA256>,
    sk: Key,
}

impl Entity {
    fn new(name: &'static str, key_id: Option<[u8; 4]>) -> Self {
        let (pk, sk) = Key::generate(&mut DefaultRNG::default()).unwrap();
        Entity { name, key_id, pk, sk }
    }

    fn issue(&self, subject: &Entity) -> Vec<u8> {
        let mut rng = DefaultRNG::default();
        let (mut a, mut b, mut c, mut d) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        let issuer = NameBuilder::new_vec_backed(&mut a).with_common_name(self.name).finish();
        let name = NameBuilder::new_vec_backed(&mut b).with_common_name(subject.name).finish();
        let mut extensions = ExtensionsBuilder::new_vec_backed(&mut d);
        if let Some(id) = &subject.key_id {
            extensions = extensions.with_subject_key_identifier(id);
        }
        if let Some(id) = &self.key_id {
            extensions = extensions.with_authority_key_identifier(&AuthorityKeyIdentifier {
                key_identifier: Some(OctetString::new(id)),
                authority_cert_issuer: None,
                authority_cert_serial_number: None,
            });
        }
        let year = |year| Time::new(year, 1, 1, 0, 0, 0).unwrap();
        let mut builder = CertificateBuilder::new(
            Int::new(&[1]).unwrap(),
            issuer.unwrap(),
            Validity::new(year(2026), year(2036)),
            name.unwrap(),
            subject.pk.to_spki_vec_backed(&mut c).unwrap(),
        );
        if let Ok(extensions) = extensions.finish() {
            builder = builder.with_extensions(extensions);
        }
        builder.sign(KeySigner::new(&self.sk, &mut rng).unwrap()).unwrap()
    }
}

const KEY: &str = "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b02010104209b2145b7a0fea90c21c03f7767e4d0df931d2c26b64a23fba95e3512cab7705ba144034200042f9e653e63b65eac28bc7c18d4a98c266e43582cbce865f021c01663572478bd3aec824489bc25baf72238a9fc94a825648a39c4d87e3491509bc7d4b0207c42";

fn iterations() -> u32 {
    1000
}

/// A file of `plain` in a `SafeContents` that is not encrypted and `encrypted` in one
/// that is, each a certificate and its attributes, with a key named "key" whose
/// `localKeyId` is `key_id`.
fn file(
    plain: &[(&[u8], BagAttributes<'_>)],
    encrypted: &[(&[u8], BagAttributes<'_>)],
    key_id: &[u8],
) -> Vec<u8> {
    let mut rng = DefaultRNG::default();
    let password = PKCS12Password::new("correct horse battery staple").unwrap();
    let mut params = [0u8; 128];
    let encryptor = PBES2Encryptor::<SHA256, 32>::new(
        password.as_utf8(),
        &[2; 16],
        iterations(),
        &mut rng,
        &mut params,
    )
    .unwrap();
    let (mut first, mut second, mut scratch) = (Vec::new(), Vec::new(), Vec::new());
    let mut builder = SafeContentsBuilder::new_vec_backed(&mut first);
    for (der, attributes) in plain {
        builder = builder.with_certificate(der, attributes);
    }
    let first = builder.finish().unwrap();
    let key_der: Vec<u8> = (0..KEY.len() / 2)
        .map(|i| u8::from_str_radix(&KEY[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    let mut builder = SafeContentsBuilder::new_vec_backed(&mut second);
    for (der, attributes) in encrypted {
        builder = builder.with_certificate(der, attributes);
    }
    if !key_id.is_empty() {
        let key = PrivateKeyInfo::from_der(&key_der).unwrap();
        let attributes = BagAttributes::none().with_friendly_name("key").with_local_key_id(key_id);
        builder = builder.with_key(&key, &attributes);
    }
    let second = builder.finish().unwrap();
    PFXBuilder::new_vec_backed(&mut scratch)
        .with_safe_contents(first)
        .with_encrypted_safe_contents(second, encryptor)
        .finish(PKCS12_MAC::<SHA256>::new(&password, &[4; 16], iterations()).unwrap())
        .unwrap()
}

fn chain_of(der: &[u8], name: &str) -> Result<Vec<Vec<u8>>, PKCS12Error> {
    let password = PKCS12Password::new("correct horse battery staple").unwrap();
    let pfx = PFX::from_ber(der, &mut []).unwrap();
    let mut out = vec![0xA5u8; 4 * der.len()];
    let result = pfx.certificate_chain_out(name, &password.decryptor(), &mut out).map(|chain| {
        assert_eq!(chain.len(), chain.iter().count());
        assert!(!chain.is_empty());
        assert_eq!(chain.as_bytes(), chain.iter_der().collect::<Vec<_>>().concat());
        for (certificate, der) in chain.iter().zip(chain.iter_der()) {
            let read = Certificate::from_der(der).unwrap();
            assert_eq!(certificate.unwrap().tbs_raw(), read.tbs_raw());
        }
        (chain.as_bytes().len(), chain.iter_der().map(<[u8]>::to_vec).collect::<Vec<_>>())
    });
    // Into a `Vec` made the length the file needs: the same chain, or the same refusal.
    let mut grown = vec![0xA5u8; 3];
    let by_vec = pfx
        .certificate_chain_vec_backed(name, &password.decryptor(), &mut grown)
        .map(|chain| chain.as_bytes().to_vec());
    assert_eq!(by_vec.ok(), result.as_ref().ok().map(|(_, chain)| chain.concat()));
    assert_eq!(grown.len(), pfx.certificate_chain_out_len());
    assert_eq!(pfx.certificate_chain_out_len(), 4 * der.len());
    match result {
        Ok((len, chain)) => {
            assert!(out[len..].iter().all(|b| *b == 0), "the chain alone is left");
            Ok(chain)
        }
        Err(e) => {
            assert!(out.iter().all(|b| *b == 0), "nothing is left after an error");
            Err(e)
        }
    }
}

#[test]
fn a_chain_is_found_by_name_and_put_in_order() {
    let root = Entity::new("Root", Some([1; 4]));
    let ca = Entity::new("CA", Some([2; 4]));
    // Another key under the CA's name, as after a key is replaced.
    let old_ca = Entity::new("CA", Some([3; 4]));
    let ee = Entity::new("EE", Some([4; 4]));
    let other = Entity::new("Other", Some([5; 4]));
    let (root_der, ca_der, old_ca_der) = (root.issue(&root), root.issue(&ca), root.issue(&old_ca));
    let (ee_der, other_der) = (ca.issue(&ee), old_ca.issue(&other));
    let none = BagAttributes::none;
    let named = |name| BagAttributes::none().with_friendly_name(name);

    // Out of order and across both `SafeContents`, the superseded CA before the one that
    // issued.
    let der = file(
        &[(&root_der, none()), (&old_ca_der, none()), (&other_der, named("other"))],
        &[(&ee_der, named("ee")), (&ca_der, named("ca"))],
        &[],
    );
    assert_eq!(chain_of(&der, "ee").unwrap(), [ee_der.clone(), ca_der.clone(), root_der.clone()]);
    assert_eq!(chain_of(&der, "other").unwrap(), [other_der.clone(), old_ca_der, root_der.clone()]);
    assert_eq!(chain_of(&der, "ca").unwrap(), [ca_der.clone(), root_der.clone()]);
    for name in ["EE", "e", "", "root"] {
        let missing = chain_of(&der, name);
        assert!(matches!(missing, Err(PKCS12Error::CertificateNotFound)), "{name:?}");
    }

    // The issuer is not in the file: the chain is as far as the file goes.
    let der = file(&[(&root_der, none())], &[(&ee_der, named("ee"))], &[]);
    assert_eq!(chain_of(&der, "ee").unwrap(), core::slice::from_ref(&ee_der));

    // A wrong password, and an output with no room.
    let pfx = PFX::from_ber(&der, &mut []).unwrap();
    let wrong = PKCS12Password::new("other").unwrap();
    let mut out = vec![0xA5u8; 4 * der.len()];
    assert!(pfx.certificate_chain_out("ee", &wrong.decryptor(), &mut out).is_err());
    assert!(out.iter().all(|b| *b == 0));
    let password = PKCS12Password::new("correct horse battery staple").unwrap();
    for short in [0, 16, ee_der.len(), root_der.len() + ee_der.len() + 8] {
        let mut out = vec![0xA5u8; short];
        let result = pfx.certificate_chain_out("ee", &password.decryptor(), &mut out);
        let Err(PKCS12Error::ASN1(e)) = result else { panic!("{short}: {result:?}") };
        assert!(matches!(e.kind(), ErrorKind::InsufficientSize { .. }), "{short}: {e:?}");
        assert!(out.iter().all(|b| *b == 0), "{short}");
    }
}

/// Without key identifiers the issuer is found by its name alone, and two certificates
/// that name each other as issuer do not go round.
#[test]
fn issuers_are_found_by_name_without_key_identifiers() {
    let root = Entity::new("Root", None);
    let ca = Entity::new("CA", None);
    let ee = Entity::new("EE", None);
    let (root_der, ca_der, ee_der) = (root.issue(&root), root.issue(&ca), ca.issue(&ee));
    let none = BagAttributes::none;
    let named = |name| BagAttributes::none().with_friendly_name(name);
    let der = file(&[(&ca_der, none()), (&root_der, none())], &[(&ee_der, named("ee"))], &[]);
    assert_eq!(chain_of(&der, "ee").unwrap(), [ee_der.clone(), ca_der.clone(), root_der]);

    // An issuer with a key identifier is taken for a certificate that names none.
    let with_id = Entity { key_id: Some([9; 4]), ..Entity::new("CA", None) };
    let ca_with_id = root.issue(&with_id);
    let der = file(&[(&ca_with_id, none())], &[(&ee_der, named("ee"))], &[]);
    assert_eq!(chain_of(&der, "ee").unwrap(), [ee_der.clone(), ca_with_id]);

    let (a, b) = (Entity::new("A", None), Entity::new("B", None));
    let (a_by_b, b_by_a) = (b.issue(&a), a.issue(&b));
    let der = file(&[(&a_by_b, named("a")), (&b_by_a, none())], &[], &[]);
    assert_eq!(chain_of(&der, "a").unwrap(), [a_by_b, b_by_a]);
}

/// A name that is a key's finds the certificate with the key's `localKeyId`, wherever it
/// is; a certificate of that name is taken first.
#[test]
fn a_keys_name_finds_its_certificate() {
    let root = Entity::new("Root", Some([1; 4]));
    let ee = Entity::new("EE", Some([4; 4]));
    let (root_der, ee_der) = (root.issue(&root), root.issue(&ee));
    let none = BagAttributes::none;
    let with_id = |id| BagAttributes::none().with_local_key_id(id);
    for encrypted in [false, true] {
        let certificates = [(&root_der[..], none()), (&ee_der[..], with_id(&[7, 7]))];
        let der = match encrypted {
            false => file(&certificates, &[], &[7, 7]),
            true => file(&[], &certificates, &[7, 7]),
        };
        assert_eq!(chain_of(&der, "key").unwrap(), [ee_der.clone(), root_der.clone()]);
    }
    // No certificate has the key's identifier.
    let der = file(&[(&root_der, none()), (&ee_der, with_id(&[7]))], &[], &[7, 7]);
    assert!(matches!(chain_of(&der, "key"), Err(PKCS12Error::CertificateNotFound)));
    // A certificate with the name itself.
    let named = BagAttributes::none().with_friendly_name("key");
    let der = file(&[(&root_der, named), (&ee_der, with_id(&[7, 7]))], &[], &[7, 7]);
    assert_eq!(chain_of(&der, "key").unwrap(), core::slice::from_ref(&root_der));
}

/// An issuer the authority key identifier names is taken before one of the same name
/// with no key identifier that comes first in the file.
#[test]
fn an_issuer_named_by_key_is_taken_before_one_found_by_name() {
    let root = Entity::new("Root", Some(*b"root"));
    let unkeyed = Entity::new("CA", None);
    let ca = Entity::new("CA", Some(*b"ca-2"));
    let ee = Entity::new("EE", None);
    let (root_der, unkeyed_der) = (root.issue(&root), root.issue(&unkeyed));
    let (ca_der, ee_der) = (root.issue(&ca), ca.issue(&ee));
    let none = BagAttributes::none;
    let named = |name| BagAttributes::none().with_friendly_name(name);
    let der = file(
        &[(&unkeyed_der, none()), (&ca_der, none()), (&root_der, none())],
        &[(&ee_der, named("ee"))],
        &[],
    );
    assert_eq!(chain_of(&der, "ee").unwrap(), [ee_der.clone(), ca_der, root_der.clone()]);
    // With that one gone, the one found by name alone serves.
    let der = file(&[(&unkeyed_der, none()), (&root_der, none())], &[(&ee_der, named("ee"))], &[]);
    assert_eq!(chain_of(&der, "ee").unwrap(), [ee_der, unkeyed_der, root_der]);
}

/// Many certificates that name each other as issuer give a chain of the most there may
/// be, and no more.
#[test]
fn a_chain_has_a_longest_length() {
    let (a, b) = (Entity::new("A", None), Entity::new("B", None));
    let certificates: Vec<Vec<u8>> = (0..PFX::MAX_CHAIN_LEN + 8)
        .map(|i| if i % 2 == 0 { a.issue(&b) } else { b.issue(&a) })
        .collect();
    let none = BagAttributes::none;
    let named = |name| BagAttributes::none().with_friendly_name(name);
    let bags: Vec<(&[u8], BagAttributes<'_>)> = certificates
        .iter()
        .enumerate()
        .map(|(i, der)| (&der[..], if i == 0 { named("leaf") } else { none() }))
        .collect();
    let der = file(&bags, &[], &[]);
    let chain = chain_of(&der, "leaf").unwrap();
    assert_eq!(chain.len(), PFX::MAX_CHAIN_LEN);
    assert_eq!(chain[0], certificates[0]);
}

/// A file BER wrote, whose key's name finds its certificate.
#[test]
fn a_chain_is_found_in_a_ber_file() {
    let text = include_str!("../pkcs12_data/bc_java_ber.hex").trim();
    let ber: Vec<u8> = (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    let password = PKCS12Password::new("pässwörd").unwrap();
    let mut scratch = Vec::new();
    let pfx = PFX::from_ber_vec_backed(&ber, &mut scratch).unwrap();
    let mut out = vec![0xA5u8; 4 * ber.len()];
    let chain = pfx.certificate_chain_out("bc key", &password.decryptor(), &mut out).unwrap();
    assert_eq!(chain.len(), 1);
    chain.iter().next().unwrap().unwrap();
}
