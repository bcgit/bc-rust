//! `PFXCredentialStoreBuilder`: what it writes is read back by `PFXCredentialStore`, by
//! OpenSSL (`BC_OPENSSL` if set, else `openssl` on the path), by bc-java and by the JDK's
//! own PKCS12 key store (`BC_JAVA_CLASSPATH`, as `pkcs12_bc_java.rs` has it), each skipped
//! where there is none, with the attributes bc-java gives its bags, the iterations asked
//! for and a salt for each derivation; and what it refuses.
#![cfg(all(feature = "pbe", feature = "ecdsa", feature = "std"))]

use super::pkcs12_common;

use std::io::Write;
use std::process::{Command, Stdio};

use bouncycastle_digest::sha2::SHA256;
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{Config, Int, OID, encode_to_vec};
use bouncycastle_pkix::operator::mac::{ID_PBMAC1, PBKDF2_params, PBKDF2Salt, PBMAC1_params};
use bouncycastle_pkix::operator::oid::ID_SHA256;
use bouncycastle_pkix::operator::pbe::{PBES2_params, PBES2Encryptor};
use bouncycastle_pkix::operator::{
    AnyKeyVerifierProvider, AnyPrivateKey, ContentSigner, ContentVerifier, ContentVerifierProvider,
    CredentialStore, HandleSigner, KeySigner, PrivateKeyHandle,
};
use bouncycastle_pkix::pkcs::PrivateKeyInfo;
use bouncycastle_pkix::pkcs::algorithms::ExportablePrivateKey;
use bouncycastle_pkix::pkcs12::oid::{
    ID_FRIENDLY_NAME, ID_LOCAL_KEY_ID, ID_ORACLE_TRUSTED_KEY_USAGE,
};
use bouncycastle_pkix::pkcs12::{
    BagAttributes, BagValue, DEFAULT_STORE_ITERATIONS, PFX, PFXCredentialStore,
    PFXCredentialStoreBuilder, PKCS12Error, PKCS12Password, SafeContents, SafeContentsBuilder,
    SafeContentsInfo,
};
use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
use bouncycastle_pkix::x509::oid::{
    ANY_EXTENDED_KEY_USAGE, ID_KP_EMAIL_PROTECTION, ID_KP_SERVER_AUTH,
};
use bouncycastle_pkix::x509::{
    AlgorithmIdentifier, AlgorithmParameters, Certificate, CertificateBuilder, ExtensionsBuilder,
    NameBuilder, Time, Validity,
};
use bouncycastle_rng::DefaultRNG;
use pkcs12_common::Entity;

/// Of 14 octets or more, which a file is written under where `bouncycastle-digest` is
/// built with its `fips` feature.
const PASSWORD: &str = "correct horse battery staple";
const ITERATIONS: u32 = 1000;

/// The entity's `PrivateKeyInfo`, encoded.
fn key_der(entity: &Entity) -> Vec<u8> {
    let mut scratch = [0u8; 256];
    let info = entity.sk.to_private_key_info(&mut scratch).unwrap();
    let mut der = vec![0u8; info.encoded_len().unwrap()];
    info.encode_out(&mut der).unwrap();
    der
}

fn password() -> PKCS12Password {
    PKCS12Password::new(PASSWORD).unwrap()
}

fn key_id(certificate_der: &[u8]) -> [u8; 20] {
    Certificate::from_der(certificate_der).unwrap().subject_public_key_info().key_identifier()
}

/// The salt and the count of one derivation of a file.
#[derive(Debug, PartialEq)]
struct Derivation {
    salt: Vec<u8>,
    iterations: u32,
}

impl Derivation {
    fn of(params: &PBKDF2_params<'_>) -> Self {
        let PBKDF2Salt::Specified(salt) = &params.salt else { panic!("no salt: {params:?}") };
        assert_eq!(params.key_length, Some(32));
        Derivation { salt: salt.as_bytes().to_vec(), iterations: params.iteration_count }
    }

    /// Of PBES2, as `algorithm` names it.
    fn of_pbes2(algorithm: &AlgorithmIdentifier<'_>) -> Self {
        let Some(AlgorithmParameters::Unknown(parameters)) = &algorithm.parameters else {
            panic!("no parameters: {algorithm:?}")
        };
        let parameters: PBES2_params<'_> = parameters.decode_as(&Config::DER).unwrap();
        let Some(AlgorithmParameters::Unknown(kdf)) = &parameters.key_derivation_func.parameters
        else {
            panic!("no parameters: {parameters:?}")
        };
        Self::of(&kdf.decode_as(&Config::DER).unwrap())
    }
}

/// A bag of a file as read: its kind, its `friendlyName`, its `localKeyId`, the purposes
/// of its trusted-key-usage attribute, each as encoded, and for a key bag its derivation.
#[derive(Debug, PartialEq)]
struct Bag {
    encrypted_part: bool,
    certificate: Option<Vec<u8>>,
    name: Option<String>,
    id: Option<Vec<u8>>,
    trusted: Option<Vec<Vec<u8>>>,
}

/// What a file holds: its bags, and its derivations, those of the encrypted parts, then
/// of the keys, then the MAC's.
struct Contents {
    bags: Vec<Bag>,
    derivations: Vec<Derivation>,
}

fn contents(file: &[u8]) -> Contents {
    let password = password();
    let pfx = PFX::from_ber(file, &mut []).unwrap();
    pfx.verify_mac(&password).unwrap();
    let decryptor = password.decryptor();
    let (mut bags, mut parts, mut keys) = (Vec::new(), Vec::new(), Vec::new());
    for info in pfx.authenticated_safe().unwrap().iter() {
        let mut opened = Vec::new();
        let (encrypted_part, safe) = match info.unwrap() {
            SafeContentsInfo::Plain(safe) => (false, safe),
            SafeContentsInfo::Encrypted(encrypted) => {
                let algorithm = &encrypted.encrypted_content_info.content_encryption_algorithm;
                parts.push(Derivation::of_pbes2(algorithm));
                let safe = SafeContents::decrypt_vec_backed(&encrypted, &decryptor, &mut opened);
                (true, safe.unwrap())
            }
            SafeContentsInfo::Other(other) => panic!("unexpected content {other:?}"),
        };
        for bag in safe.iter() {
            let bag = bag.unwrap();
            let certificate = match bag.value().unwrap() {
                BagValue::ShroudedKey(key) => {
                    keys.push(Derivation::of_pbes2(&key.encryption_algorithm));
                    None
                }
                BagValue::Cert(cert) => Some(cert.x509_certificate_der().unwrap().to_vec()),
                other => panic!("unexpected bag {other:?}"),
            };
            // The attributes are in DER's order for a SET OF.
            let attributes: Vec<Vec<u8>> = bag
                .bag_attributes
                .iter()
                .flat_map(|attributes| attributes.iter())
                .map(|attribute| encode_to_vec(&attribute.unwrap()).unwrap())
                .collect();
            assert!(attributes.is_sorted(), "{attributes:?}");
            let name = bag.friendly_name().unwrap();
            let name = name.map(|name| name.chars().map(Result::unwrap).collect());
            let id = bag.local_key_id().unwrap().map(<[u8]>::to_vec);
            let trusted =
                bag.bag_attributes.iter().flat_map(|attributes| attributes.iter()).find_map(
                    |attribute| {
                        let attribute = attribute.unwrap();
                        (attribute.attr_type == ID_ORACLE_TRUSTED_KEY_USAGE).then(|| {
                            attribute
                                .attr_values
                                .iter()
                                .map(|value| value.unwrap().raw().to_vec())
                                .collect()
                        })
                    },
                );
            bags.push(Bag { encrypted_part, certificate, name, id, trusted });
        }
    }
    let mac = pfx.mac_data.as_ref().unwrap();
    let mac = if mac.mac.digest_algorithm.algorithm == ID_PBMAC1 {
        let Some(AlgorithmParameters::Unknown(parameters)) = &mac.mac.digest_algorithm.parameters
        else {
            panic!("no parameters: {mac:?}")
        };
        let parameters: PBMAC1_params<'_> = parameters.decode_as(&Config::DER).unwrap();
        Derivation::of(&parameters.key_derivation_func.parameters)
    } else {
        assert_eq!(mac.mac.digest_algorithm.algorithm, ID_SHA256);
        Derivation { salt: mac.mac_salt.as_bytes().to_vec(), iterations: mac.iterations }
    };
    let derivations = parts.into_iter().chain(keys).chain([mac]).collect();
    Contents { bags, derivations }
}

/// The purposes of a trusted-key-usage attribute, encoded.
fn purposes(purposes: &[OID<'_>]) -> Option<Vec<Vec<u8>>> {
    Some(purposes.iter().map(|purpose| encode_to_vec(purpose).unwrap()).collect())
}

/// Two keys, one with a chain of three, and two certificates on their own, one of them
/// the root of that chain: the store reads back the aliases, keys that sign and the
/// chains, and has every certificate; the bags are laid out and named as bc-java's; and
/// every derivation is of the count asked for, under a salt of its own.
#[test]
fn what_the_builder_writes_the_store_reads() {
    let (root, ca, server) = (Entity::new("Root"), Entity::new("CA"), Entity::new("Server"));
    let (other, trusted) = (Entity::new("Other"), Entity::new("Trusted"));
    let (root_der, ca_der, server_der) = (root.issue(&root), root.issue(&ca), ca.issue(&server));
    let (other_der, trusted_der) = (other.issue(&other), trusted.issue(&trusted));
    let (server_key, other_key) = (key_der(&server), key_der(&other));
    let server_info = PrivateKeyInfo::from_der(&server_key).unwrap();
    let other_info = PrivateKeyInfo::from_der(&other_key).unwrap();

    let password = password();
    let mut rng = DefaultRNG::default();
    for pkcs12_mac in [false, true] {
        let mut builder = PFXCredentialStoreBuilder::new(&password, &mut rng)
            .with_iterations(ITERATIONS)
            .with_private_key("server", &server_info, &[&server_der, &ca_der, &root_der])
            .with_certificate("root", &root_der)
            .with_private_key("other", &other_info, &[&other_der])
            .with_certificate("trusted", &trusted_der);
        if pkcs12_mac {
            builder = builder.with_pkcs12_mac();
        }
        let file = builder.finish().unwrap();

        let store = PFXCredentialStore::from_ber(&file, &password).unwrap();
        assert_eq!(store.aliases().collect::<Vec<_>>(), ["server", "other"]);
        for (alias, info, leaf, chain) in [
            ("server", &server_info, &server_der, [&server_der[..], &ca_der, &root_der].concat()),
            ("other", &other_info, &other_der, other_der.clone()),
        ] {
            let key = store.key(alias).unwrap();
            let expected = AnyPrivateKey::from_private_key_info(info).unwrap();
            // A private key prints an identifier of its public key.
            assert_eq!(format!("{key:?}"), format!("{expected:?}"), "{alias}");
            let credential = store.credential(alias).unwrap().unwrap();
            assert_eq!(credential.certificates_der(), chain, "{alias}");

            // The key signs what its certificate verifies.
            let algorithm = key.signature_algorithm().unwrap();
            let (mut signer_rng, mut message) = (DefaultRNG::default(), [0u8; 64]);
            let signer = HandleSigner::new(key, &algorithm, &mut signer_rng, &mut message);
            let signature = signer.unwrap().sign(b"signed by a key of the store").unwrap();
            let leaf = Certificate::from_der(leaf).unwrap();
            let provider =
                AnyKeyVerifierProvider::from_spki(leaf.subject_public_key_info()).unwrap();
            let mut verifier = provider.verifier(&algorithm, &signature).unwrap();
            verifier.do_update(b"signed by a key of the store");
            verifier.do_verify_final().unwrap();
        }
        assert!(store.key("root").is_none() && store.key("trusted").is_none());

        // Each key's certificate, those on their own, then what is left of the chains,
        // the root once.
        let all = [&server_der[..], &other_der, &root_der, &trusted_der, &ca_der];
        assert_eq!(store.certificates().collect::<Vec<_>>(), all);

        let named = |name: &str| Some(name.to_string());
        let (server_id, other_id) = (key_id(&server_der).to_vec(), key_id(&other_der).to_vec());
        let any = || purposes(&[ANY_EXTENDED_KEY_USAGE]);
        let certificate = |der: &[u8], name: Option<String>, id: Option<&Vec<u8>>, trusted| Bag {
            encrypted_part: true,
            certificate: Some(der.to_vec()),
            name,
            id: id.cloned(),
            trusted,
        };
        let key = |name: &str, id: &Vec<u8>| Bag {
            encrypted_part: false,
            certificate: None,
            name: named(name),
            id: Some(id.clone()),
            trusted: None,
        };
        let contents = contents(&file);
        assert_eq!(
            contents.bags,
            [
                certificate(&server_der, named("server"), Some(&server_id), None),
                certificate(&other_der, named("other"), Some(&other_id), None),
                certificate(&root_der, named("root"), None, any()),
                certificate(&trusted_der, named("trusted"), None, any()),
                certificate(&ca_der, None, None, None),
                key("server", &server_id),
                key("other", &other_id),
            ]
        );

        // The certificates' part, the two keys and the MAC: each derivation is of the
        // count asked for, the MAC of RFC 7292 of twice it, under a salt of its own.
        let derivations = &contents.derivations;
        assert_eq!(derivations.len(), 4);
        for (at, derivation) in derivations.iter().enumerate() {
            let is_mac = at == 3;
            let expected = if is_mac && pkcs12_mac { 2 * ITERATIONS } else { ITERATIONS };
            assert_eq!(derivation.iterations, expected, "derivation {at}");
            assert_eq!(derivation.salt.len(), 16, "derivation {at}");
            assert_ne!(derivation.salt, [0u8; 16], "derivation {at}");
            for other in derivations.iter().skip(at + 1) {
                assert_ne!(derivation.salt, other.salt, "derivation {at}");
            }
        }
        let pfx = PFX::from_ber(&file, &mut []).unwrap();
        let mac = pfx.mac_data.as_ref().unwrap();
        let expected = if pkcs12_mac { ID_SHA256 } else { ID_PBMAC1 };
        assert_eq!(mac.mac.digest_algorithm.algorithm, expected);

        // What a reader does is those counts: the store opens the part and the two keys,
        // and no fewer iterations than theirs will do; the MAC is its own.
        let enough = 3 * u64::from(ITERATIONS);
        let open =
            |max| PFXCredentialStore::from_ber_with_max_total_iterations(&file, &password, max);
        open(enough).unwrap();
        let refused = open(enough - 1).map(|_| ()).unwrap_err();
        assert_eq!(refused, PKCS12Error::PKIX(PKIXError::NotAcceptedByPolicy));
        let mac_iterations = derivations[3].iterations;
        pfx.verify_mac_with_max_iterations(&password, mac_iterations).unwrap();
        let refused = pfx.verify_mac_with_max_iterations(&password, mac_iterations - 1);
        assert_eq!(refused, Err(PKCS12Error::PKIX(PKIXError::NotAcceptedByPolicy)));

        let wrong = PKCS12Password::new("another password of 14 or more").unwrap();
        assert!(PFXCredentialStore::from_ber(&file, &wrong).is_err());
    }
}

/// Two files of the same entries share no salt: each is drawn.
#[test]
fn every_file_has_salts_of_its_own() {
    let server = Entity::new("Server");
    let (der, key) = (server.issue(&server), key_der(&server));
    let info = PrivateKeyInfo::from_der(&key).unwrap();
    let password = password();
    let mut rng = DefaultRNG::default();
    for pkcs12_mac in [false, true] {
        let mut file = || {
            let mut builder = PFXCredentialStoreBuilder::new(&password, &mut rng)
                .with_iterations(ITERATIONS)
                .with_private_key("server", &info, &[&der]);
            if pkcs12_mac {
                builder = builder.with_pkcs12_mac();
            }
            builder.finish().unwrap()
        };
        let (first, second) = (contents(&file()).derivations, contents(&file()).derivations);
        assert_eq!((first.len(), second.len()), (3, 3));
        for (at, derivation) in first.iter().enumerate() {
            assert!(second.iter().all(|other| other.salt != derivation.salt), "derivation {at}");
        }
    }
}

/// A certificate on its own is trusted for the purposes of its extKeyUsage extension, in
/// DER's order, and for any purpose if it has none; a key's certificate has no such
/// attribute, whatever its extensions.
#[test]
fn a_certificate_on_its_own_is_trusted_for_its_purposes() {
    let (issuer, plain) = (Entity::new("Issuer"), Entity::new("Plain"));
    let with_usage = |subject: &Entity| {
        let mut rng = DefaultRNG::default();
        let (mut a, mut b, mut c, mut d) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        let issuer_name = NameBuilder::new_vec_backed(&mut a).with_common_name(issuer.name);
        let name = NameBuilder::new_vec_backed(&mut b).with_common_name(subject.name);
        // Not in the order of their encodings.
        let extensions = ExtensionsBuilder::new_vec_backed(&mut d)
            .with_extended_key_usage(false, &[ID_KP_EMAIL_PROTECTION, ID_KP_SERVER_AUTH])
            .finish()
            .unwrap();
        let year = |year| Time::new(year, 1, 1, 0, 0, 0).unwrap();
        CertificateBuilder::new(
            Int::new(&[7]).unwrap(),
            issuer_name.finish().unwrap(),
            Validity::new(year(2026), year(2036)),
            name.finish().unwrap(),
            subject.pk.to_spki_vec_backed(&mut c).unwrap(),
        )
        .with_extensions(extensions)
        .sign(KeySigner::new(&issuer.sk, &mut rng).unwrap())
        .unwrap()
    };
    let (server, limited) = (Entity::new("Server"), Entity::new("Limited"));
    let (server_der, limited_der, plain_der) =
        (with_usage(&server), with_usage(&limited), issuer.issue(&plain));
    let key = key_der(&server);
    // Long enough for its attribute to come after the other in DER's order.
    let (long_alias, other_der) = ("n".repeat(200), plain.issue(&plain));
    let password = password();
    let mut rng = DefaultRNG::default();
    let file = PFXCredentialStoreBuilder::new(&password, &mut rng)
        .with_iterations(ITERATIONS)
        .with_certificate("limited", &limited_der)
        .with_private_key("server", &PrivateKeyInfo::from_der(&key).unwrap(), &[&server_der])
        .with_certificate("plain", &plain_der)
        .with_certificate(&long_alias, &other_der)
        .finish()
        .unwrap();
    let trusted: Vec<_> =
        contents(&file).bags.into_iter().map(|bag| (bag.name, bag.trusted)).collect();
    let named = |name: &str| Some(name.to_string());
    assert_eq!(
        trusted,
        [
            (named("server"), None),
            (named("limited"), purposes(&[ID_KP_SERVER_AUTH, ID_KP_EMAIL_PROTECTION])),
            (named("plain"), purposes(&[ANY_EXTENDED_KEY_USAGE])),
            (named(&long_alias), purposes(&[ANY_EXTENDED_KEY_USAGE])),
            (named("server"), None),
        ]
    );
    let store = PFXCredentialStore::from_ber(&file, &password).unwrap();
    assert_eq!(store.aliases().collect::<Vec<_>>(), ["server"]);
    let all = [&server_der[..], &limited_der, &plain_der, &other_der];
    assert_eq!(store.certificates().collect::<Vec<_>>(), all);
}

/// With no count given a builder is at `DEFAULT_STORE_ITERATIONS`, which it prints with
/// its aliases and no more, and a file of no entries is one a store reads nothing from.
#[test]
fn the_default_iterations_and_a_file_of_no_entries() {
    assert_eq!(DEFAULT_STORE_ITERATIONS, 300_000);
    let server = Entity::new("Server");
    let (der, key) = (server.issue(&server), key_der(&server));
    let password = password();
    let mut rng = DefaultRNG::default();
    let builder = PFXCredentialStoreBuilder::new(&password, &mut rng)
        .with_private_key("server", &PrivateKeyInfo::from_der(&key).unwrap(), &[&der])
        .with_certificate("trusted", &der);
    assert_eq!(
        format!("{builder:?}"),
        "PFXCredentialStoreBuilder { iterations: 300000, pkcs12_mac: false, \
         aliases: [\"server\", \"trusted\"], .. }"
    );
    let builder = builder.with_iterations(ITERATIONS).with_pkcs12_mac();
    assert!(format!("{builder:?}").contains("iterations: 1000, pkcs12_mac: true"));

    for pkcs12_mac in [false, true] {
        let mut builder =
            PFXCredentialStoreBuilder::new(&password, &mut rng).with_iterations(ITERATIONS);
        if pkcs12_mac {
            builder = builder.with_pkcs12_mac();
        }
        let file = builder.finish().unwrap();
        let contents = contents(&file);
        assert!(contents.bags.is_empty());
        assert_eq!(contents.derivations.len(), 2);
        let store = PFXCredentialStore::from_ber(&file, &password).unwrap();
        assert_eq!(store.aliases().count(), 0);
        assert_eq!(store.certificates().count(), 0);
    }
}

#[test]
fn what_the_builder_refuses() {
    let (server, other) = (Entity::new("Server"), Entity::new("Other"));
    let (der, other_der) = (server.issue(&server), other.issue(&other));
    let key = key_der(&server);
    let info = PrivateKeyInfo::from_der(&key).unwrap();
    let password = password();
    let builder = || {
        // Nothing is drawn before a refusal.
        let rng = Box::leak(Box::new(DefaultRNG::default()));
        PFXCredentialStoreBuilder::new(&password, rng).with_iterations(ITERATIONS)
    };
    let creation = |text| Err(PKCS12Error::InvalidForCreation(text));

    // An alias a second time, whichever kind of entry has it, and whatever the case of
    // its letters, those the JDK's key store folds and bc-java's does not among them.
    let again = "an alias another entry has";
    for (first, second) in [
        ("a", "a"),
        ("key", "Key"),
        ("KEY one", "key ONE"),
        ("k\u{E4}y", "k\u{C4}y"),
        ("\u{3A3}", "\u{3C3}"),
        // A capital sigma that ends a word is the final sigma in Java's lowercase.
        ("\u{391}\u{3A3}", "\u{3B1}\u{3C2}"),
        // A character whose lowercase is two.
        ("\u{130}", "i\u{307}"),
    ] {
        let refused = builder()
            .with_private_key(first, &info, &[&der])
            .with_private_key(second, &info, &[&other_der])
            .finish();
        assert_eq!(refused, creation(again));
        let refused =
            builder().with_private_key(first, &info, &[&der]).with_certificate(second, &der);
        assert_eq!(refused.finish(), creation(again));
        let refused = builder().with_certificate(first, &der).with_certificate(second, &other_der);
        assert_eq!(refused.finish(), creation(again));
        let refused =
            builder().with_certificate(first, &der).with_private_key(second, &info, &[&der]);
        assert_eq!(refused.finish(), creation(again));
    }
    // What differs in more than case is two: no Java key store takes these for one. So
    // is an alias that another begins with.
    let file = builder().with_certificate("a", &der).with_certificate("ab", &der);
    assert_eq!(contents(&file.finish().unwrap()).bags.len(), 2);
    let file = builder().with_certificate("ab", &der).with_certificate("a", &der);
    assert_eq!(contents(&file.finish().unwrap()).bags.len(), 2);
    let file = builder().with_certificate("stra\u{DF}e", &der).with_certificate("STRASSE", &der);
    assert_eq!(contents(&file.finish().unwrap()).bags.len(), 2);

    // A key with no certificate, and the first refusal is the one reported.
    let no_certificate = "a private key with no certificate";
    assert_eq!(builder().with_private_key("a", &info, &[]).finish(), creation(no_certificate));
    let refused = builder()
        .with_private_key("a", &info, &[])
        .with_certificate("b", &der)
        .with_certificate("b", &der);
    assert_eq!(refused.finish(), creation(no_certificate));

    // An alias that is no `friendlyName`.
    let not_a_name = "a friendlyName that is empty or not a BMPString";
    for alias in ["", "\u{1F511}"] {
        assert_eq!(builder().with_certificate(alias, &der).finish(), creation(not_a_name));
        let refused = builder().with_private_key(alias, &info, &[&der]);
        assert_eq!(refused.finish(), creation(not_a_name), "{alias:?}");
    }
    // U+0000 ends the name for a reader of C strings; U+FFFF is a character like another.
    let with_nul = "a friendlyName with U+0000";
    for alias in ["\0", "a\0", "a\0b"] {
        assert_eq!(builder().with_certificate(alias, &der).finish(), creation(with_nul));
        let refused = builder().with_private_key(alias, &info, &[&der]);
        assert_eq!(refused.finish(), creation(with_nul), "{alias:?}");
    }
    assert!(builder().with_certificate("a\u{FFFF}", &der).finish().is_ok());

    // What is not the DER of a certificate, alone or in a chain.
    let mut longer = der.clone();
    longer.push(0);
    for bad in [&[][..], &der[..der.len() - 1], &longer, &key] {
        let refused = builder().with_certificate("a", bad).finish();
        assert!(matches!(refused, Err(PKCS12Error::ASN1(_))), "{refused:?}");
        let refused = builder().with_private_key("a", &info, &[&der, bad]).finish();
        assert!(matches!(refused, Err(PKCS12Error::ASN1(_))), "{refused:?}");
    }

    // Fewer iterations than the operators take, for either MAC; and more than a reader
    // derives, which the MAC of RFC 7292 reaches at half the count, the most a reader
    // derives being written.
    let too_many = "a derivation of more work than a reader takes";
    for pkcs12_mac in [false, true] {
        let mut rng = DefaultRNG::default();
        let mut with_alias = |iterations, alias: &str| {
            let builder = PFXCredentialStoreBuilder::new(&password, &mut rng)
                .with_iterations(iterations)
                .with_certificate(alias, &der);
            if pkcs12_mac { builder.with_pkcs12_mac() } else { builder }.finish()
        };
        let too_few = PKIXError::InvalidForCreation("fewer than MIN_ITERATIONS iterations");
        assert_eq!(with_alias(99, "a"), Err(PKCS12Error::PKIX(too_few)));
        let most = if pkcs12_mac { 500_000 } else { 1_000_000 };
        // The most is past that check, which comes before any other of `finish`: what
        // is refused there is the alias, before a key is derived.
        assert_eq!(with_alias(most, "a\0"), creation("a friendlyName with U+0000"));
        assert_eq!(with_alias(most + 1, "a\0"), creation(too_many));
        assert_eq!(with_alias(most + 1, "a"), creation(too_many));
        assert_eq!(with_alias(u32::MAX, "a"), creation(too_many));
    }
}

/// A password of fewer than 14 octets is refused where the operators refuse one, and
/// nowhere else.
#[test]
fn a_short_password_is_the_operators_to_refuse() {
    use bouncycastle_core::errors::{KDFError, KeyMaterialError};
    let refused_by_pbkdf2 = match bouncycastle_digest::pbkdf2::admit_password(13) {
        Ok(()) => false,
        Err(KDFError::KeyMaterialError(KeyMaterialError::SecurityStrength(_))) => true,
        Err(other) => panic!("not the refusal of the password: {other:?}"),
    };
    let server = Entity::new("Server");
    let (der, key) = (server.issue(&server), key_der(&server));
    let info = PrivateKeyInfo::from_der(&key).unwrap();
    let short = PKCS12Password::new("thirteen octs").unwrap();
    let mut rng = DefaultRNG::default();
    for pkcs12_mac in [false, true] {
        let mut builder = PFXCredentialStoreBuilder::new(&short, &mut rng)
            .with_iterations(ITERATIONS)
            .with_private_key("server", &info, &[&der]);
        if pkcs12_mac {
            builder = builder.with_pkcs12_mac();
        }
        match builder.finish() {
            Ok(file) => {
                assert!(!refused_by_pbkdf2);
                let store = PFXCredentialStore::from_ber(&file, &short).unwrap();
                assert_eq!(store.aliases().collect::<Vec<_>>(), ["server"]);
            }
            Err(e) => {
                assert!(refused_by_pbkdf2, "{e:?}");
                assert!(matches!(e, PKCS12Error::PKIX(PKIXError::KDF(_))), "{e:?}");
            }
        }
    }
}

/// The scratch lengths `SafeContentsBuilder` gives for a certificate's bag and a shrouded
/// key's are enough, bag after bag, with no attributes and with attributes longer than a
/// key, and for a bag with none one octet fewer is not.
#[test]
fn a_fixed_scratch_of_the_lengths_given_holds_the_bags() {
    fn encryptor(params: &mut [u8; 144]) -> PBES2Encryptor<'_, SHA256, 32> {
        let (mut rng, password) = (DefaultRNG::default(), password());
        let utf8 = password.as_utf8();
        PBES2Encryptor::new(utf8, &[7; 16], ITERATIONS, &mut rng, params).unwrap()
    }
    let server = Entity::new("Server");
    let (der, key) = (server.issue(&server), key_der(&server));
    let info = PrivateKeyInfo::from_der(&key).unwrap();
    // A stand-in for a certificate long enough for the longest headers a file has.
    let long = vec![0x5A; 70_000];
    let attributes = BagAttributes::none().with_friendly_name("server").with_local_key_id(&[1; 20]);
    let none = BagAttributes::none();
    let long_name = "n".repeat(200);
    let long_attributes = BagAttributes::none()
        .with_friendly_name(&long_name)
        .with_trusted_key_usage(&[ANY_EXTENDED_KEY_USAGE, ID_KP_SERVER_AUTH]);

    let certificate_len =
        |der: &[u8], a| SafeContentsBuilder::certificate_scratch_len(der, a).unwrap();
    let key_len = |a| {
        let mut params = [0u8; 144];
        SafeContentsBuilder::shrouded_key_scratch_len(&info, &encryptor(&mut params), a).unwrap()
    };

    // One bag: the length is the least.
    for len in [certificate_len(&der, &none), certificate_len(&long, &none)] {
        let certificate = if len > 70_000 { &long } else { &der };
        let mut scratch = vec![0u8; len];
        SafeContentsBuilder::new(&mut scratch)
            .with_certificate(certificate, &none)
            .finish()
            .unwrap();
        let refused = SafeContentsBuilder::new(&mut scratch[..len - 1])
            .with_certificate(certificate, &none)
            .finish();
        assert!(matches!(refused, Err(PKCS12Error::ASN1(_))), "{refused:?}");
    }
    assert!(key_len(&long_attributes) > key_len(&none) + 400);
    for attributes in [&none, &long_attributes] {
        let len = key_len(attributes);
        let (mut scratch, mut params) = (vec![0u8; len], [0u8; 144]);
        SafeContentsBuilder::new(&mut scratch)
            .with_shrouded_key(&info, encryptor(&mut params), attributes)
            .finish()
            .unwrap();
        // Without the attributes' length there is not the room.
        let mut params = [0u8; 144];
        let refused = SafeContentsBuilder::new(&mut scratch[..key_len(&none) - 1])
            .with_shrouded_key(&info, encryptor(&mut params), attributes)
            .finish();
        assert!(matches!(refused, Err(PKCS12Error::ASN1(_))), "{refused:?}");
    }

    // Bags of each kind and length, with attributes and without, in the sum of theirs.
    let sum = certificate_len(&der, &attributes)
        + key_len(&attributes)
        + certificate_len(&long, &attributes)
        + key_len(&none)
        + certificate_len(&der, &none);
    let (mut scratch, mut first, mut second) = (vec![0u8; sum], [0u8; 144], [0u8; 144]);
    let safe = SafeContentsBuilder::new(&mut scratch)
        .with_certificate(&der, &attributes)
        .with_shrouded_key(&info, encryptor(&mut first), &attributes)
        .with_certificate(&long, &attributes)
        .with_shrouded_key(&info, encryptor(&mut second), &none)
        .with_certificate(&der, &none)
        .finish()
        .unwrap();
    assert_eq!(SafeContents::from_ber(safe, &mut []).unwrap().iter().count(), 5);
    // No bags are two octets.
    assert_eq!(SafeContentsBuilder::new(&mut [0u8; 2]).finish().unwrap(), [0x30, 0x00]);

    // The three attributes at once, in DER's order: the usage, shorter than the others,
    // first, then the identifier, then a name longer than both.
    let three = BagAttributes::none()
        .with_friendly_name(&long_name)
        .with_local_key_id(&[1; 20])
        .with_trusted_key_usage(&[ANY_EXTENDED_KEY_USAGE]);
    let mut scratch = vec![0u8; certificate_len(&der, &three)];
    let safe =
        SafeContentsBuilder::new(&mut scratch).with_certificate(&der, &three).finish().unwrap();
    let safe = SafeContents::from_ber(safe, &mut []).unwrap();
    let bag = safe.iter().next().unwrap().unwrap();
    let written: Vec<Vec<u8>> = bag
        .bag_attributes
        .iter()
        .flat_map(|attributes| attributes.iter())
        .map(|attribute| encode_to_vec(&attribute.unwrap()).unwrap())
        .collect();
    assert_eq!(written.len(), 3);
    assert!(written.is_sorted(), "{written:?}");
    let types: Vec<_> = bag
        .bag_attributes
        .iter()
        .flat_map(|attributes| attributes.iter())
        .map(|attribute| attribute.unwrap().attr_type)
        .collect();
    assert_eq!(types, [ID_ORACLE_TRUSTED_KEY_USAGE, ID_LOCAL_KEY_ID, ID_FRIENDLY_NAME]);

    // Attributes that cannot be written are refused by the query as by the builder.
    let no_purpose = BagAttributes::none().with_trusted_key_usage(&[]);
    for bad in [BagAttributes::none().with_friendly_name(""), no_purpose] {
        let refused = SafeContentsBuilder::certificate_scratch_len(&der, &bad);
        assert!(matches!(refused, Err(PKCS12Error::InvalidForCreation(_))), "{refused:?}");
        let mut params = [0u8; 144];
        let refused =
            SafeContentsBuilder::shrouded_key_scratch_len(&info, &encryptor(&mut params), &bad);
        assert!(matches!(refused, Err(PKCS12Error::InvalidForCreation(_))), "{refused:?}");
        let mut scratch = [0u8; 1024];
        let refused = SafeContentsBuilder::new(&mut scratch).with_certificate(&der, &bad).finish();
        assert!(matches!(refused, Err(PKCS12Error::InvalidForCreation(_))), "{refused:?}");
    }
}

/// The OpenSSL program: `BC_OPENSSL` if set and not empty, else `openssl` on the path.
fn openssl_program() -> String {
    let named = std::env::var("BC_OPENSSL").ok().filter(|program| !program.is_empty());
    named.unwrap_or_else(|| "openssl".to_string())
}

/// The program's version, as (major, minor), or `None` with a message where there is none
/// to run.
fn openssl_version() -> Option<(u32, u32)> {
    let Ok(output) = Command::new(openssl_program()).arg("version").output() else {
        eprintln!("openssl not found; skipping");
        return None;
    };
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    let version = text.strip_prefix("OpenSSL ").and_then(|rest| {
        let mut numbers = rest.split('.').map(|n| n.parse::<u32>().ok());
        Some((numbers.next()??, numbers.next()??))
    });
    if version.is_none() {
        eprintln!("{:?} is not an OpenSSL version; skipping", text.trim_end());
    }
    version
}

fn openssl(args: &[&str], input: &[u8]) -> (bool, String) {
    let mut child = Command::new(openssl_program())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let input = input.to_vec();
    let writer = std::thread::spawn(move || stdin.write_all(&input));
    let output = child.wait_with_output().unwrap();
    let _ = writer.join();
    (output.status.success(), String::from_utf8_lossy(&output.stdout).into_owned())
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Two keys, each with its self-signed certificate, and a certificate on its own.
fn two_keys_and_a_certificate(pkcs12_mac: bool) -> (Vec<u8>, [[u8; 20]; 2]) {
    let (one, two, trusted) = (Entity::new("One"), Entity::new("Two"), Entity::new("Trusted"));
    let (one_der, two_der, trusted_der) =
        (one.issue(&one), two.issue(&two), trusted.issue(&trusted));
    let (one_key, two_key) = (key_der(&one), key_der(&two));
    let password = password();
    let mut rng = DefaultRNG::default();
    let mut builder = PFXCredentialStoreBuilder::new(&password, &mut rng)
        .with_iterations(ITERATIONS)
        .with_private_key("one", &PrivateKeyInfo::from_der(&one_key).unwrap(), &[&one_der])
        .with_private_key("two", &PrivateKeyInfo::from_der(&two_key).unwrap(), &[&two_der])
        .with_certificate("trusted", &trusted_der);
    if pkcs12_mac {
        builder = builder.with_pkcs12_mac();
    }
    (builder.finish().unwrap(), [key_id(&one_der), key_id(&two_der)])
}

/// OpenSSL verifies the MAC and prints both keys and the three certificates, each key and
/// its certificate under the alias and the identifier they share. PBMAC1 is read by 3.5;
/// an older OpenSSL is given the MAC of RFC 7292 alone.
#[test]
fn openssl_reads_what_the_builder_writes() {
    let Some(version) = openssl_version() else { return };
    for pkcs12_mac in [true, false] {
        if !pkcs12_mac && version < (3, 5) {
            eprintln!("OpenSSL {version:?} is not 3.5 or later; skipping PBMAC1");
            continue;
        }
        let (file, ids) = two_keys_and_a_certificate(pkcs12_mac);
        let pass = format!("pass:{PASSWORD}");
        let (ok, out) = openssl(&["pkcs12", "-nodes", "-passin", &pass], &file);
        assert!(ok, "openssl refused the file");
        assert_eq!(out.matches("BEGIN PRIVATE KEY").count(), 2, "{out}");
        assert_eq!(out.matches("BEGIN CERTIFICATE").count(), 3, "{out}");
        for (alias, id) in ["one", "two"].iter().zip(&ids) {
            let id: Vec<String> = id.iter().map(|b| format!("{b:02X}")).collect();
            let attributes =
                format!("    friendlyName: {alias}\n    localKeyID: {} \n", id.join(" "));
            // Once on the certificate and once on the key.
            assert_eq!(out.matches(&attributes).count(), 2, "{attributes}{out}");
        }
        assert_eq!(out.matches("    friendlyName: trusted\n").count(), 1, "{out}");
        let (ok, _) = openssl(&["pkcs12", "-nodes", "-passin", "pass:wrong"], &file);
        assert!(!ok, "openssl took a wrong password");
    }
}

/// `Pkcs12Interop.java` with `args`, or `None` without a class path.
fn java(args: &[&str]) -> Option<std::process::Output> {
    let Ok(classpath) = std::env::var("BC_JAVA_CLASSPATH") else {
        eprintln!("BC_JAVA_CLASSPATH not set; skipping the Java cross-check");
        return None;
    };
    let source = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/bc_java/Pkcs12Interop.java");
    Some(Command::new("java").args(["-cp", &classpath, source]).args(args).output().expect("java"))
}

/// bc-java loads the file under either MAC and finds both keys under their aliases, each
/// with the certificate its key is for; another password is refused.
#[test]
fn bc_java_reads_what_the_builder_writes() {
    for pkcs12_mac in [true, false] {
        let (file, _) = two_keys_and_a_certificate(pkcs12_mac);
        let Some(output) = java(&["read", &to_hex(&file), PASSWORD]) else { return };
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        let stdout = String::from_utf8_lossy(&output.stdout);
        let mut keys: Vec<&str> = stdout.lines().collect();
        keys.sort_unstable();
        assert_eq!(keys, ["KEY one EC", "KEY two EC"]);
        let refused = java(&["read", &to_hex(&file), "another password"]).unwrap();
        assert!(!refused.status.success(), "a wrong password was taken");
    }
}

/// The key stores of Bouncy Castle and of the JDK itself both list the two keys and the
/// certificate on its own, which the JDK's knows by its trusted-key-usage attribute. The
/// file is under the MAC of RFC 7292: a JDK may have no PBMAC1.
#[test]
fn java_key_stores_list_every_entry() {
    let (file, _) = two_keys_and_a_certificate(true);
    for provider in ["BC", "JDK"] {
        let Some(output) = java(&["list", &to_hex(&file), PASSWORD, provider]) else { return };
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        let stdout = String::from_utf8_lossy(&output.stdout);
        let mut entries: Vec<&str> = stdout.lines().collect();
        entries.sort_unstable();
        assert_eq!(entries, ["CERT trusted", "KEY one", "KEY two"], "{provider}");
    }
}
