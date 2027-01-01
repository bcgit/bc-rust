//! `PFXCredentialStore` over a file of several keys: what it finds is what the `PFX`
//! methods find for each alias, every certificate of the file is given, and each encrypted
//! part is opened once, two of one length, or of the same octets, being two.
#![cfg(all(feature = "pbe", feature = "ecdsa", feature = "std"))]

use super::pkcs12_common;

use bouncycastle_digest::sha2::SHA256;
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{OctetString, encode_to_vec, oid};
use bouncycastle_pkix::operator::pbe::PBES2Encryptor;
use bouncycastle_pkix::operator::{AnyPrivateKey, CredentialStore};
use bouncycastle_pkix::pkcs::algorithms::ExportablePrivateKey;
use bouncycastle_pkix::pkcs12::{
    BagAttributes, PFX, PFXBuilder, PFXCredentialStore, PKCS12_MAC, PKCS12Error, PKCS12Password,
    SafeContentsBuilder, SafeContentsInfo,
};
use bouncycastle_rng::DefaultRNG;
use pkcs12_common::Entity;

const PASSWORD: &str = "correct horse battery staple";
const ITERATIONS: u32 = 1000;

fn encryptor<'p>(
    password: &PKCS12Password,
    salt: u8,
    params: &'p mut [u8; 128],
) -> PBES2Encryptor<'p, SHA256, 32> {
    let mut rng = DefaultRNG::default();
    PBES2Encryptor::new(password.as_utf8(), &[salt; 16], ITERATIONS, &mut rng, params).unwrap()
}

/// A file as most writers lay one out: the certificates in a `SafeContents` that is
/// encrypted, and each of `keys` shrouded under its name in one that is not, the
/// encrypted one first or second.
fn file(
    certificates: &[(&[u8], BagAttributes<'_>)],
    keys: &[(&Entity, BagAttributes<'_>)],
    certificates_first: bool,
) -> Vec<u8> {
    let password = PKCS12Password::new(PASSWORD).unwrap();
    let (mut certs, mut shrouded, mut scratch) = (Vec::new(), Vec::new(), Vec::new());
    let mut builder = SafeContentsBuilder::new_vec_backed(&mut certs);
    for (der, attributes) in certificates {
        builder = builder.with_certificate(der, attributes);
    }
    let certs = builder.finish().unwrap();
    let mut params = vec![[0u8; 128]; keys.len()];
    let mut builder = SafeContentsBuilder::new_vec_backed(&mut shrouded);
    for (i, ((entity, attributes), params)) in keys.iter().zip(&mut params).enumerate() {
        let mut info = [0u8; 256];
        let info = entity.sk.to_private_key_info(&mut info).unwrap();
        let encryptor = encryptor(&password, 16 + i as u8, params);
        builder = builder.with_shrouded_key(&info, encryptor, attributes);
    }
    let shrouded = builder.finish().unwrap();
    let mut params = [0u8; 128];
    let encryptor = encryptor(&password, 2, &mut params);
    let builder = PFXBuilder::new_vec_backed(&mut scratch);
    let builder = if certificates_first {
        builder.with_encrypted_safe_contents(certs, encryptor).with_safe_contents(shrouded)
    } else {
        builder.with_safe_contents(shrouded).with_encrypted_safe_contents(certs, encryptor)
    };
    builder.finish(PKCS12_MAC::<SHA256>::new(&password, &[4; 16], ITERATIONS).unwrap()).unwrap()
}

/// The aliases, keys and chains of the store are those the `PFX` methods give for each
/// key's name, and `certificates` has every certificate of the file in its order.
#[test]
fn a_store_of_several_keys_is_what_the_file_gives_for_each() {
    let (root, ca) = (Entity::new("Root"), Entity::new("CA"));
    let (one, two, three) = (Entity::new("One"), Entity::new("Two"), Entity::new("Three"));
    let trusted = Entity::new("Trusted");
    let (root_der, ca_der) = (root.issue(&root), root.issue(&ca));
    let (one_der, two_der, trusted_der) =
        (ca.issue(&one), root.issue(&two), trusted.issue(&trusted));
    let named = |name| BagAttributes::none().with_friendly_name(name);
    // "one" has its certificate by name, "two" by its `localKeyId`, "three" has none, and
    // the last certificate is in no key's chain.
    let certificates = [
        (&one_der[..], named("one")),
        (&root_der[..], BagAttributes::none()),
        (&two_der[..], BagAttributes::none().with_local_key_id(&[2])),
        (&ca_der[..], BagAttributes::none()),
        (&trusted_der[..], named("trusted")),
    ];
    let keys = [
        (&two, named("two").with_local_key_id(&[2])),
        (&one, named("one")),
        (&three, named("three")),
    ];
    let password = PKCS12Password::new(PASSWORD).unwrap();
    for certificates_first in [true, false] {
        let file = file(&certificates, &keys, certificates_first);
        let store = PFXCredentialStore::from_ber(&file, &password).unwrap();

        let pfx = PFX::from_ber(&file, &mut []).unwrap();
        let decryptor = password.decryptor();
        let mut scratch = vec![0u8; pfx.private_key_info_out_len()];
        let names = pfx.key_friendly_names(&decryptor, &mut scratch).unwrap();
        assert_eq!(names, ["two", "one", "three"]);
        assert_eq!(store.aliases().collect::<Vec<_>>(), names);
        for name in &names {
            let info = pfx.private_key_info_out(name, &decryptor, &mut scratch).unwrap();
            let key = AnyPrivateKey::from_private_key_info(&info).unwrap();
            // A private key prints an identifier of its public key.
            assert_eq!(format!("{:?}", store.key(name).unwrap()), format!("{key:?}"), "{name}");
            let mut out = vec![0u8; pfx.certificate_chain_out_len()];
            let chain = match pfx.certificate_chain_out(name, &decryptor, &mut out) {
                Ok(chain) => chain.as_bytes().to_vec(),
                Err(PKCS12Error::CertificateNotFound) => Vec::new(),
                Err(e) => panic!("{name}: {e:?}"),
            };
            let credential = store.credential(name).unwrap().unwrap();
            assert_eq!(credential.certificates_der(), chain, "{name}");
        }
        let chain = |name| store.credential(name).unwrap().unwrap().certificates_der().to_vec();
        assert_eq!(chain("one"), [&one_der[..], &ca_der, &root_der].concat());
        assert_eq!(chain("two"), [&two_der[..], &root_der].concat());
        assert!(chain("three").is_empty());
        assert_ne!(format!("{:?}", store.key("one")), format!("{:?}", store.key("two")));

        let all = [&one_der[..], &root_der, &two_der, &ca_der, &trusted_der];
        assert_eq!(store.certificates().collect::<Vec<_>>(), all);
    }
}

/// The encrypted `SafeContents` is opened once and each shrouded key once, however many
/// keys there are: the iterations of the part and of the three keys are enough, and one
/// fewer is not.
#[test]
fn each_encrypted_part_is_opened_once() {
    let (one, two, three) = (Entity::new("One"), Entity::new("Two"), Entity::new("Three"));
    let (one_der, two_der) = (one.issue(&one), two.issue(&two));
    let named = |name| BagAttributes::none().with_friendly_name(name);
    let certificates = [(&one_der[..], named("one")), (&two_der[..], named("two"))];
    let keys = [(&one, named("one")), (&two, named("two")), (&three, named("three"))];
    let password = PKCS12Password::new(PASSWORD).unwrap();
    let enough = 4 * u64::from(ITERATIONS);
    for certificates_first in [true, false] {
        let file = file(&certificates, &keys, certificates_first);
        let open =
            |max| PFXCredentialStore::from_ber_with_max_total_iterations(&file, &password, max);
        let store = open(enough).unwrap();
        assert_eq!(store.aliases().collect::<Vec<_>>(), ["one", "two", "three"]);
        assert_eq!(store.certificates().collect::<Vec<_>>(), [&one_der[..], &two_der]);
        let refused = open(enough - 1).map(|_| ()).unwrap_err();
        assert_eq!(refused, PKCS12Error::PKIX(PKIXError::NotAcceptedByPolicy));
    }
}

/// A file with certificates and no key is a store with no entry, whose certificates are
/// the file's; two that are the same are both given.
#[test]
fn a_file_of_certificates_alone_gives_them() {
    let root = Entity::new("Root");
    let root_der = root.issue(&root);
    let certificates = [(&root_der[..], BagAttributes::none()); 2];
    let file = file(&certificates, &[], true);
    let password = PKCS12Password::new(PASSWORD).unwrap();
    let store = PFXCredentialStore::from_ber(&file, &password).unwrap();
    assert_eq!(store.aliases().count(), 0);
    assert_eq!(store.certificates().collect::<Vec<_>>(), [&root_der[..], &root_der]);
}

/// A `SafeContents` of `keys`, each in a `keyBag` under its name, and one of
/// `certificates`, the shorter brought to the same number of cipher blocks as the other
/// with a `secretBag`, which a store passes over.
fn two_parts_of_one_length(
    keys: &[(&Entity, &str)],
    certificates: &[(&[u8], &str)],
) -> (Vec<u8>, Vec<u8>) {
    let named = |name| BagAttributes::none().with_friendly_name(name);
    let part = |with_keys: bool, filler: Option<usize>| {
        let mut scratch = Vec::new();
        let mut builder = SafeContentsBuilder::new_vec_backed(&mut scratch);
        if with_keys {
            for (entity, name) in keys {
                let mut info = [0u8; 256];
                let info = entity.sk.to_private_key_info(&mut info).unwrap();
                builder = builder.with_key(&info, &named(name));
            }
        } else {
            for (der, name) in certificates {
                builder = builder.with_certificate(der, &named(name));
            }
        }
        if let Some(len) = filler {
            let value = encode_to_vec(&OctetString::new(&vec![0x5A; len])).unwrap();
            builder = builder.with_secret(oid!("1.2.3.4"), &value, &BagAttributes::none());
        }
        builder.finish().unwrap().to_vec()
    };
    let (key_part, certificate_part) = (part(true, None), part(false, None));
    let keys_are_shorter = key_part.len() < certificate_part.len();
    let longer = key_part.len().max(certificate_part.len());
    let filled = (0..longer)
        .map(|len| part(keys_are_shorter, Some(len)))
        .find(|filled| filled.len() / 16 == longer / 16)
        .expect("a filler that makes up the difference");
    if keys_are_shorter { (filled, certificate_part) } else { (key_part, filled) }
}

/// A file of `parts`, each encrypted, under the MAC.
fn file_of_encrypted_parts(parts: &[&[u8]]) -> Vec<u8> {
    let password = PKCS12Password::new(PASSWORD).unwrap();
    let mut params = vec![[0u8; 128]; parts.len()];
    let mut scratch = Vec::new();
    let mut builder = PFXBuilder::new_vec_backed(&mut scratch);
    for (i, (part, params)) in parts.iter().zip(&mut params).enumerate() {
        builder = builder.with_encrypted_safe_contents(part, encryptor(&password, i as u8, params));
    }
    builder.finish(PKCS12_MAC::<SHA256>::new(&password, &[4; 16], ITERATIONS).unwrap()).unwrap()
}

/// The encrypted content of each part of `file`, every one of them encrypted.
fn encrypted_contents(file: &[u8]) -> Vec<Vec<u8>> {
    let pfx = PFX::from_ber(file, &mut []).unwrap();
    let parts = pfx.authenticated_safe().unwrap();
    parts
        .iter()
        .map(|info| match info.unwrap() {
            SafeContentsInfo::Encrypted(encrypted) => {
                encrypted.encrypted_content_info.encrypted_content.unwrap().as_bytes().to_vec()
            }
            other => panic!("not an encrypted part: {other:?}"),
        })
        .collect()
}

/// Two encrypted parts of one length, the keys in one and their certificates in the
/// other: each is opened to what it holds, in either order.
#[test]
fn two_encrypted_parts_of_one_length_are_two() {
    let (one, two) = (Entity::new("One"), Entity::new("Two"));
    let (one_der, two_der) = (one.issue(&one), two.issue(&two));
    let (keys, certificates) = two_parts_of_one_length(
        &[(&one, "one"), (&two, "two")],
        &[(&one_der, "one"), (&two_der, "two")],
    );
    assert_ne!(keys, certificates);
    let password = PKCS12Password::new(PASSWORD).unwrap();
    for parts in [[&keys[..], &certificates], [&certificates[..], &keys]] {
        let file = file_of_encrypted_parts(&parts);
        let contents = encrypted_contents(&file);
        assert_eq!(contents.len(), 2);
        assert_eq!(contents[0].len(), contents[1].len(), "the parts are of one length");
        let store = PFXCredentialStore::from_ber(&file, &password).unwrap();
        assert_eq!(store.aliases().collect::<Vec<_>>(), ["one", "two"]);
        for (alias, entity, der) in [("one", &one, &one_der), ("two", &two, &two_der)] {
            let mut info = [0u8; 256];
            let info = entity.sk.to_private_key_info(&mut info).unwrap();
            let key = AnyPrivateKey::from_private_key_info(&info).unwrap();
            assert_eq!(format!("{:?}", store.key(alias).unwrap()), format!("{key:?}"), "{alias}");
            let credential = store.credential(alias).unwrap().unwrap();
            assert_eq!(credential.certificates_der(), &der[..], "{alias}");
        }
        assert_eq!(store.certificates().collect::<Vec<_>>(), [&one_der[..], &two_der]);
        // Each of the two is opened, once.
        let enough = 2 * u64::from(ITERATIONS);
        let open =
            |max| PFXCredentialStore::from_ber_with_max_total_iterations(&file, &password, max);
        open(enough).unwrap();
        let refused = open(enough - 1).map(|_| ()).unwrap_err();
        assert_eq!(refused, PKCS12Error::PKIX(PKIXError::NotAcceptedByPolicy));
    }
}

/// A file with the same encrypted part twice, octet for octet: each is opened, and what
/// the store gives is what the `PFX` methods give for the file.
#[test]
fn an_encrypted_part_the_file_has_twice_is_two() {
    let one = Entity::new("One");
    let one_der = one.issue(&one);
    let named = BagAttributes::none().with_friendly_name("one");
    let mut scratch = Vec::new();
    let mut info = [0u8; 256];
    let info = one.sk.to_private_key_info(&mut info).unwrap();
    let part = SafeContentsBuilder::new_vec_backed(&mut scratch)
        .with_key(&info, &named)
        .with_certificate(&one_der, &named)
        .finish()
        .unwrap();
    let once = file_of_encrypted_parts(&[part]);
    let once = PFX::from_ber(&once, &mut []).unwrap();
    let password = PKCS12Password::new(PASSWORD).unwrap();
    let mut scratch = Vec::new();
    let file = PFXBuilder::new_vec_backed(&mut scratch)
        .with_pfx(&once)
        .with_pfx(&once)
        .finish(PKCS12_MAC::<SHA256>::new(&password, &[4; 16], ITERATIONS).unwrap())
        .unwrap();
    let pfx = PFX::from_ber(&file, &mut []).unwrap();
    let contents = encrypted_contents(&file);
    assert_eq!(contents.len(), 2);
    assert_eq!(contents[0], contents[1], "the two parts are the same octets");

    let store = PFXCredentialStore::from_ber(&file, &password).unwrap();
    let decryptor = password.decryptor();
    let mut scratch = vec![0u8; pfx.private_key_info_out_len()];
    let names = pfx.key_friendly_names(&decryptor, &mut scratch).unwrap();
    assert_eq!(store.aliases().collect::<Vec<_>>(), names);
    assert!(names.iter().all(|name| name == "one") && !names.is_empty());
    let key = AnyPrivateKey::from_private_key_info(&info).unwrap();
    assert_eq!(format!("{:?}", store.key("one").unwrap()), format!("{key:?}"));
    let mut out = vec![0u8; pfx.certificate_chain_out_len()];
    let chain = pfx.certificate_chain_out("one", &decryptor, &mut out).unwrap();
    let credential = store.credential("one").unwrap().unwrap();
    assert_eq!(credential.certificates_der(), chain.as_bytes());
    assert_eq!(store.certificates().collect::<Vec<_>>(), [&one_der[..], &one_der]);

    let enough = 2 * u64::from(ITERATIONS);
    let open = |max| PFXCredentialStore::from_ber_with_max_total_iterations(&file, &password, max);
    open(enough).unwrap();
    let refused = open(enough - 1).map(|_| ()).unwrap_err();
    assert_eq!(refused, PKCS12Error::PKIX(PKIXError::NotAcceptedByPolicy));
}

/// `part` with the last arc changed to `arc` in the last identifier in it that starts as
/// `prefix` does.
fn with_last_arc(part: &[u8], prefix: &[u8], arc: u8) -> Vec<u8> {
    let mut changed = part.to_vec();
    let at = (0..part.len()).rfind(|at| part[*at..].starts_with(prefix)).unwrap();
    changed[at + prefix.len()] = arc;
    changed
}

/// A `certBag` that does not decode fails the store, in a file with no key to have it in
/// its chain; one of a type that is not `x509Certificate` is passed over.
#[test]
fn a_certificate_bag_that_does_not_decode_fails_the_store() {
    // pkcs-12 bagtypes (RFC 7292 Appendix D), without the last arc: keyBag is 1 and
    // certBag 3; and pkcs-9 certTypes, where x509Certificate is 1 and sdsiCertificate 2.
    const BAG_TYPE: &[u8] =
        &[0x06, 0x0B, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C, 0x0A, 0x01];
    const CERT_TYPE: &[u8] = &[0x06, 0x0A, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x16];
    let (one, two) = (Entity::new("One"), Entity::new("Two"));
    let (one_der, two_der) = (one.issue(&one), two.issue(&two));
    let password = PKCS12Password::new(PASSWORD).unwrap();
    let none = BagAttributes::none();
    let file = |part: &[u8], encrypted: bool| {
        if encrypted {
            return file_of_encrypted_parts(&[part]);
        }
        let mut scratch = Vec::new();
        PFXBuilder::new_vec_backed(&mut scratch)
            .with_safe_contents(part)
            .finish(PKCS12_MAC::<SHA256>::new(&password, &[4; 16], ITERATIONS).unwrap())
            .unwrap()
    };

    // A key's `PrivateKeyInfo` where a `CertBag` is to be, after a certificate.
    let (mut scratch, mut info) = (Vec::new(), [0u8; 256]);
    let info = one.sk.to_private_key_info(&mut info).unwrap();
    let part = SafeContentsBuilder::new_vec_backed(&mut scratch)
        .with_certificate(&two_der, &none)
        .with_key(&info, &none)
        .finish()
        .unwrap();
    let part = with_last_arc(part, BAG_TYPE, 3);
    for encrypted in [false, true] {
        let refused = PFXCredentialStore::from_ber(&file(&part, encrypted), &password);
        assert!(matches!(refused, Err(PKCS12Error::ASN1(_))), "{:?}", refused.err());
    }

    // An `sdsiCertificate` between two certificates.
    let mut scratch = Vec::new();
    let sdsi = SafeContentsBuilder::new_vec_backed(&mut scratch)
        .with_certificate(b"\x16\x04sdsi", &none)
        .finish()
        .unwrap();
    let sdsi = with_last_arc(sdsi, CERT_TYPE, 2);
    let certificate = |der: &[u8]| {
        let mut scratch = Vec::new();
        SafeContentsBuilder::new_vec_backed(&mut scratch)
            .with_certificate(der, &none)
            .finish()
            .unwrap()
            .to_vec()
    };
    // The bags of the three, in one `SafeContents`: each is a SEQUENCE of one bag, short
    // enough for a header of four octets or fewer.
    let bags = |part: &[u8]| {
        let header = if part[1] < 0x80 { 2 } else { 2 + usize::from(part[1] & 0x7F) };
        part[header..].to_vec()
    };
    let content =
        [bags(&certificate(&one_der)), bags(&sdsi), bags(&certificate(&two_der))].concat();
    let len = u16::try_from(content.len()).unwrap().to_be_bytes();
    let part = [&[0x30, 0x82][..], &len, &content].concat();
    for encrypted in [false, true] {
        let store = PFXCredentialStore::from_ber(&file(&part, encrypted), &password).unwrap();
        assert_eq!(store.aliases().count(), 0);
        assert_eq!(store.certificates().collect::<Vec<_>>(), [&one_der[..], &two_der]);
    }
}
