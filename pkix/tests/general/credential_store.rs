//! `CredentialStore`: a PKCS #12 file read into memory, and a stand-in for a device whose
//! keys never leave it, each used through the trait alone.
#![cfg(all(
    feature = "pbe",
    feature = "ecdsa",
    feature = "eddsa",
    feature = "ecdh",
    feature = "mldsa",
    feature = "std"
))]

use std::sync::Mutex;

use bouncycastle_core::traits::RNG;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::P256;
use bouncycastle_ec::ecdsa::ECDSA;
use bouncycastle_ec::ed25519::Ed25519;
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::ErrorKind;
use bouncycastle_pkix::operator::pbe::PBES2Encryptor;
use bouncycastle_pkix::operator::{
    AnyKeyVerifierProvider, AnyPrivateKey, ContentSigner, ContentVerifier, ContentVerifierProvider,
    Credential, CredentialStore, PKIXSignatureAlgorithm, PrivateKeyHandle,
    StreamingPrivateKeyHandle,
};
use bouncycastle_pkix::pkcs::PrivateKeyInfo;
use bouncycastle_pkix::pkcs12::{
    BagAttributes, DEFAULT_MAX_TOTAL_ITERATIONS, PFX, PFXBuilder, PFXCredentialStore, PKCS12_MAC,
    PKCS12Error, PKCS12Password, STORE_MAX_TOTAL_ITERATIONS, SafeContentsBuilder,
};
use bouncycastle_pkix::x509::{AlgorithmIdentifier, Certificate, oid};
use bouncycastle_rng::DefaultRNG;

const MESSAGE: &[u8] = b"signed with a key found by its alias";

fn data(dir: &str, name: &str) -> Vec<u8> {
    let path = format!("{}/tests/{dir}/{name}.der", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// A file with, in a `SafeContents` that is not encrypted, OpenSSL's Ed25519 key shrouded
/// under the name "ed" and its certificate, and in one that is, its P-256 key under "ec"
/// with no certificate, its X25519 key under "x", its 1024-bit RSA key under "small", its
/// P-384 key under no name, and `extra`, if there is one, under "ec" as well.
fn build_file(extra: Option<&[u8]>) -> Vec<u8> {
    build_file_with(extra, true)
}

/// The file of `build_file`, with its MAC or with none.
fn build_file_with(extra: Option<&[u8]>, mac: bool) -> Vec<u8> {
    let mut rng = DefaultRNG::default();
    let password = PKCS12Password::new("correct horse battery staple").unwrap();
    let iterations = 1000;
    let (mut params, mut key_params) = ([0u8; 128], [0u8; 128]);
    let key_encryptor = PBES2Encryptor::<SHA256, 32>::new(
        password.as_utf8(),
        &[3; 16],
        iterations,
        &mut rng,
        &mut key_params,
    )
    .unwrap();
    let (ed, ed_cert) = (data("eddsa_data", "ed25519"), data("eddsa_data", "ed25519-cert"));
    let (ec, x, unnamed) = (
        data("pkcs8_data", "ec-p256"),
        data("pkcs8_data", "x25519"),
        data("pkcs8_data", "ec-p384"),
    );
    let (mut first, mut second, mut scratch) = (Vec::new(), Vec::new(), Vec::new());
    let named = |name| BagAttributes::none().with_friendly_name(name);

    let first = SafeContentsBuilder::new_vec_backed(&mut first)
        .with_shrouded_key(
            &PrivateKeyInfo::from_der(&ed).unwrap(),
            key_encryptor,
            &named("ed").with_local_key_id(&[1]),
        )
        .with_certificate(&ed_cert, &BagAttributes::none().with_local_key_id(&[1]))
        .finish()
        .unwrap();
    let small = data("pkcs8_data", "rsa-1024");
    let mut builder = SafeContentsBuilder::new_vec_backed(&mut second);
    if let Some(extra) = extra {
        builder = builder.with_key(&PrivateKeyInfo::from_der(extra).unwrap(), &named("last"));
    }
    let second = builder
        .with_key(&PrivateKeyInfo::from_der(&small).unwrap(), &named("small"))
        .with_key(&PrivateKeyInfo::from_der(&ec).unwrap(), &named("ec"))
        .with_key(&PrivateKeyInfo::from_der(&x).unwrap(), &named("x"))
        .with_key(&PrivateKeyInfo::from_der(&unnamed).unwrap(), &BagAttributes::none())
        .finish()
        .unwrap();
    let mut rng2 = DefaultRNG::default();
    let encryptor = PBES2Encryptor::<SHA256, 32>::new(
        password.as_utf8(),
        &[2; 16],
        iterations,
        &mut rng2,
        &mut params,
    )
    .unwrap();
    let builder = PFXBuilder::new_vec_backed(&mut scratch)
        .with_safe_contents(first)
        .with_encrypted_safe_contents(second, encryptor);
    if mac {
        builder.finish(PKCS12_MAC::<SHA256>::new(&password, &[4; 16], iterations).unwrap()).unwrap()
    } else {
        builder.finish_unprotected().unwrap()
    }
}

/// A file with no MAC is a store only when that is asked for, and one with a MAC has it
/// verified either way.
#[test]
fn a_file_with_no_mac_is_opened_when_that_is_allowed() {
    let password = PKCS12Password::new("correct horse battery staple").unwrap();
    let wrong = PKCS12Password::new("wp").unwrap();
    let (with, without) = (build_file_with(None, true), build_file_with(None, false));
    assert!(PFX::from_ber(&with, &mut []).unwrap().has_mac());
    assert!(!PFX::from_ber(&without, &mut []).unwrap().has_mac());

    let refused = PFXCredentialStore::from_ber(&without, &password).unwrap_err();
    assert_eq!(refused, PKCS12Error::NoMAC);
    let store = PFXCredentialStore::from_ber_allow_no_mac(&without, &password).unwrap();
    assert_eq!(aliases(&store), ["ed", "ec"]);
    verifies(
        &store.credential("ed").unwrap().unwrap(),
        &ed25519(),
        &sign(&store, "ed", &ed25519()).unwrap(),
    );
    // The password still opens the parts.
    assert!(PFXCredentialStore::from_ber_allow_no_mac(&without, &wrong).is_err());

    let store = PFXCredentialStore::from_ber_allow_no_mac(&with, &password).unwrap();
    assert_eq!(aliases(&store), ["ed", "ec"]);
    let refused = PFXCredentialStore::from_ber_allow_no_mac(&with, &wrong).unwrap_err();
    assert!(matches!(refused, PKCS12Error::PKIX(PKIXError::MAC(_))), "{refused:?}");
}

/// The store makes no more iterations over a file's parts than it is allowed, the file's
/// MAC having verified.
#[test]
fn a_store_is_bounded_in_the_iterations_it_makes() {
    let password = PKCS12Password::new("correct horse battery staple").unwrap();
    let file = build_file_with(None, true);
    let open = |max| PFXCredentialStore::from_ber_with_max_total_iterations(&file, &password, max);
    assert_eq!(aliases(&open(STORE_MAX_TOTAL_ITERATIONS).unwrap()), ["ed", "ec"]);
    // One part of the file is encrypted and the key under "ed" is shrouded, each under
    // 1,000 iterations, and each is opened once.
    assert_eq!(aliases(&open(2_000).unwrap()), ["ed", "ec"]);
    for max in [0, 999, 1_000, 1_999] {
        let refused = open(max).unwrap_err();
        assert_eq!(refused, PKCS12Error::PKIX(PKIXError::NotAcceptedByPolicy), "{max}");
    }
    assert_eq!(STORE_MAX_TOTAL_ITERATIONS, 16 * DEFAULT_MAX_TOTAL_ITERATIONS);
}

/// A signature over `MESSAGE` by the key under `alias`, with whatever store it is in.
fn sign(
    store: &dyn CredentialStore,
    alias: &str,
    algorithm: &AlgorithmIdentifier<'_>,
) -> Result<Vec<u8>, PKIXError> {
    let credential = store.credential(alias)?.expect("the alias is the store's");
    let mut rng = DefaultRNG::default();
    let mut signature = vec![0u8; credential.key().max_signature_len()];
    let len = credential.key().sign_out(MESSAGE, algorithm, &mut rng, &mut signature)?;
    signature.truncate(len);
    Ok(signature)
}

fn aliases(store: &dyn CredentialStore) -> Vec<String> {
    let mut aliases = Vec::new();
    store.for_each_alias(&mut |alias| aliases.push(alias.to_owned())).unwrap();
    aliases
}

fn ed25519() -> AlgorithmIdentifier<'static> {
    <Ed25519 as PKIXSignatureAlgorithm<64>>::algorithm_identifier()
}

fn ecdsa() -> AlgorithmIdentifier<'static> {
    <ECDSA<P256, SHA256> as PKIXSignatureAlgorithm<64>>::algorithm_identifier()
}

/// `signature` over `MESSAGE` verifies under the key of the credential's own certificate.
fn verifies(credential: &Credential<'_>, algorithm: &AlgorithmIdentifier<'_>, signature: &[u8]) {
    let leaf = credential.iter_der().next().unwrap();
    let certificate = Certificate::from_der(leaf).unwrap();
    let provider =
        AnyKeyVerifierProvider::from_spki(&certificate.tbs().subject_public_key_info).unwrap();
    let mut verifier = provider.verifier(algorithm, signature).unwrap();
    verifier.do_update(MESSAGE);
    verifier.do_verify_final().unwrap();
}

#[test]
fn a_pkcs12_file_is_a_store_of_its_named_signing_keys() {
    let file = build_file(None);
    let password = PKCS12Password::new("correct horse battery staple").unwrap();
    let store = PFXCredentialStore::from_ber(&file, &password).unwrap();

    // Every named key bag's name, once, whatever its key; the scratch is left zeroized.
    let pfx = PFX::from_ber(&file, &mut []).unwrap();
    let mut scratch = vec![0xA5u8; 3 * file.len()];
    let names = pfx.key_friendly_names(&password.decryptor(), &mut scratch).unwrap();
    assert_eq!(names, ["ed", "small", "ec", "x"]);
    assert!(scratch.iter().all(|b| *b == 0));
    let wrong = PKCS12Password::new("wp").unwrap();
    scratch.fill(0xA5);
    assert!(pfx.key_friendly_names(&wrong.decryptor(), &mut scratch).is_err());
    assert!(scratch.iter().all(|b| *b == 0));

    // The key agreement key, the RSA key of a size not served and the key with no name
    // are not entries.
    assert_eq!(store.aliases().collect::<Vec<_>>(), ["ed", "ec"]);
    assert_eq!(aliases(&store), ["ed", "ec"]);
    assert_eq!(format!("{store:?}"), r#"["ed", "ec"]"#);
    assert!(store.credential("x").unwrap().is_none());
    assert!(store.credential("").unwrap().is_none());
    // The one certificate of the file, which is in a chain as well.
    assert_eq!(store.certificates().collect::<Vec<_>>(), [&data("eddsa_data", "ed25519-cert")[..]]);

    let ed = store.credential("ed").unwrap().unwrap();
    assert_eq!(ed.key().algorithm().algorithm, oid::ID_ED25519);
    let certificate = data("eddsa_data", "ed25519-cert");
    assert_eq!(ed.certificates_der(), certificate);
    assert_eq!(ed.iter_der().collect::<Vec<_>>(), [&certificate[..]]);
    assert_eq!(format!("{ed:?}"), "Credential { certificates: 1 }");
    verifies(&ed, &ed25519(), &sign(&store, "ed", &ed25519()).unwrap());
    assert_eq!(sign(&store, "ed", &ecdsa()), Err(PKIXError::AlgorithmMismatch));

    // A key the file has no certificate for is an entry with no chain.
    let ec = store.credential("ec").unwrap().unwrap();
    let algorithm = ec.key().algorithm();
    assert_eq!(algorithm.algorithm, oid::ID_EC_PUBLIC_KEY);
    assert!(ec.certificates_der().is_empty() && ec.iter_der().next().is_none());
    let signature = sign(&store, "ec", &ecdsa()).unwrap();
    // A signature that does not fit says so, and the key's own type signs in pieces.
    let mut short = [0u8; 8];
    let refused = ec.key().sign_out(MESSAGE, &ecdsa(), &mut DefaultRNG::default(), &mut short);
    let required = ec.key().max_signature_len();
    assert!(
        matches!(&refused, Err(PKIXError::ASN1(e)) if matches!(e.kind(), ErrorKind::InsufficientSize { required: r } if *r == required)),
        "{refused:?}"
    );
    // A key asked for an algorithm that is not its own refuses, whichever kind it is.
    for (alias, other) in [("ec", ed25519()), ("ed", ecdsa())] {
        let refused = sign(&store, alias, &other);
        assert!(matches!(refused, Err(PKIXError::AlgorithmMismatch)), "{refused:?}");
    }
    let ed_key = store.credential("ed").unwrap().unwrap().key();
    assert_eq!(ed_key.max_signature_len(), 64);
    let refused = ed_key.sign_out(MESSAGE, &ed25519(), &mut DefaultRNG::default(), &mut [0u8; 63]);
    assert!(matches!(refused, Err(PKIXError::ASN1(_))), "{refused:?}");
    assert!(store.key("x").is_none());
    let mut rng = DefaultRNG::default();
    let key = store.key("ed").unwrap();
    let mut scratch = [0u8; 64];
    let mut signer =
        StreamingPrivateKeyHandle::signer(key, &ed25519(), &mut rng, &mut scratch).unwrap();
    let (head, tail) = MESSAGE.split_at(3);
    signer.do_update(head);
    signer.do_update(tail);
    let mut pieces = [0u8; 64];
    let len = signer.do_final_out(&mut pieces).unwrap();
    verifies(&ed, &ed25519(), &pieces[..len]);
    let public = data("pkcs8_data", "ec-p256-pub");
    let spki: bouncycastle_pkix::x509::SubjectPublicKeyInfo<'_> =
        bouncycastle_pkix::asn1::decode_from_slice(&public, &Default::default()).unwrap();
    assert_eq!(spki.algorithm, algorithm);
    let provider = AnyKeyVerifierProvider::from_spki(&spki).unwrap();
    let mut verifier = provider.verifier(&ecdsa(), &signature).unwrap();
    verifier.do_update(MESSAGE);
    verifier.do_verify_final().unwrap();

    // A key of a kind that is read and is not a valid one fails the whole file.
    let bad = build_file(Some(&data("pkcs8_data", "ml-dsa-44-bad-both")));
    assert!(matches!(
        PFXCredentialStore::from_ber(&bad, &password),
        Err(PKCS12Error::PKIX(PKIXError::Signature(_)))
    ));
    let twice = build_file(Some(&data("pkcs8_data", "ec-p384")));
    let store = PFXCredentialStore::from_ber(&twice, &password).unwrap();
    assert_eq!(store.aliases().collect::<Vec<_>>(), ["ed", "last", "ec"]);

    // A wrong password shows at the MAC, and a file that is not one is refused.
    assert!(matches!(
        PFXCredentialStore::from_ber(&file, &wrong),
        Err(PKCS12Error::PKIX(PKIXError::MAC(_)))
    ));
    assert!(PFXCredentialStore::from_ber(&file[..file.len() - 1], &password).is_err());
}

/// A stand-in for a device: its keys are reached only through their handles, which say
/// what they were asked for.
struct Token {
    slots: Vec<(String, TokenKey, Vec<u8>)>,
}

struct TokenKey {
    inside: AnyPrivateKey,
    asked: Mutex<Vec<Vec<u8>>>,
}

impl PrivateKeyHandle for TokenKey {
    fn algorithm(&self) -> AlgorithmIdentifier<'static> {
        self.inside.algorithm()
    }

    fn max_signature_len(&self) -> usize {
        self.inside.max_signature_len()
    }

    fn sign_out(
        &self,
        message: &[u8],
        algorithm: &AlgorithmIdentifier<'_>,
        rng: &mut dyn RNG,
        signature: &mut [u8],
    ) -> Result<usize, PKIXError> {
        self.asked.lock().unwrap().push(algorithm.algorithm.as_bytes().to_vec());
        self.inside.sign_out(message, algorithm, rng, signature)
    }
}

impl CredentialStore for Token {
    fn for_each_alias(&self, visit: &mut dyn FnMut(&str)) -> Result<(), PKIXError> {
        self.slots.iter().for_each(|(alias, ..)| visit(alias));
        Ok(())
    }

    fn credential(&self, alias: &str) -> Result<Option<Credential<'_>>, PKIXError> {
        if alias == "locked" {
            return Err(PKIXError::NotAcceptedByPolicy);
        }
        let slot = self.slots.iter().find(|(name, ..)| name == alias);
        Ok(slot.map(|(_, key, certificates)| Credential::new(key, certificates)))
    }
}

#[test]
fn a_store_whose_keys_stay_inside_it_signs_through_the_same_calls() {
    let key = data("eddsa_data", "ed25519");
    let inside =
        AnyPrivateKey::from_private_key_info(&PrivateKeyInfo::from_der(&key).unwrap()).unwrap();
    let certificate = data("eddsa_data", "ed25519-cert");
    // Two certificates, then octets that are not one: the chain ends there.
    let chain = [&certificate[..], &certificate, &[0xFF, 0x00]].concat();
    let token = Token {
        slots: vec![("slot 1".into(), TokenKey { inside, asked: Mutex::default() }, chain)],
    };
    assert_eq!(aliases(&token), ["slot 1"]);
    // Which kind of store it is can be decided at run time.
    let file = build_file(None);
    let pfx = PFXCredentialStore::from_ber(
        &file,
        &PKCS12Password::new("correct horse battery staple").unwrap(),
    )
    .unwrap();
    let stores: [(&dyn CredentialStore, &str); 2] = [(&token, "slot 1"), (&pfx, "ed")];
    for (store, alias) in stores {
        let credential = store.credential(alias).unwrap().unwrap();
        verifies(&credential, &ed25519(), &sign(store, alias, &ed25519()).unwrap());
    }
    assert_eq!(token.credential("locked").map(|_| ()), Err(PKIXError::NotAcceptedByPolicy));

    let credential = token.credential("slot 1").unwrap().unwrap();
    assert_eq!(credential.iter_der().collect::<Vec<_>>(), [&certificate[..], &certificate]);
    let copy = credential;
    verifies(&copy, &ed25519(), &sign(&token, "slot 1", &ed25519()).unwrap());
    assert_eq!(sign(&token, "slot 1", &ecdsa()), Err(PKIXError::AlgorithmMismatch));
    let asked = token.slots[0].1.asked.lock().unwrap();
    let (ed, ec) = (ed25519(), ecdsa());
    assert_eq!(*asked, [ed.algorithm.as_bytes(), ed.algorithm.as_bytes(), ec.algorithm.as_bytes()]);
}
