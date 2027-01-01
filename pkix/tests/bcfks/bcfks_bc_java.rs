//! BCFKS key stores bc-java wrote, read here: the signed store of its `BCFKSStoreTest.java`
//! (see `bcfks_samples.rs`); the four `tests/bcfks_data/bc_java_*.txt`, which are what
//! `tests/bc_java/BcfksInterop.java` printed under bc-java 1.88-SNAPSHOT (commit
//! 6750ab22e0), named by its first three arguments, the passwords being those below; and,
//! when `BC_JAVA_CLASSPATH` names its provider and util jars and `java` (11 or later,
//! which runs a source file) is on the path, stores that program writes as the test runs.
//! With the same class path, the stores `BCFKSBuilder` writes are loaded by bc-java
//! (`tests/bc_java/BcfksLoad.java`), and what it finds in them compared with what went in.
#![cfg(all(feature = "bcfks", feature = "std", feature = "ecdsa", feature = "rsa"))]

use std::collections::HashMap;
use std::process::Command;

use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_digest::scrypt::ScryptParams;
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{
    Any, Config, GeneralizedTime, Null, OID, OctetString, SliceReader, UTF8String, encode_to_vec,
    oid,
};
use bouncycastle_pkix::bcfks::{
    BCFKSBuilder, BCFKSCredentialStore, BCFKSDecryptor, BCFKSError, BCFKSProtection,
    EncryptedSecretKeyData, ObjectStore, ObjectStoreIntegrityCheck, PbkdKeyData, SecretKeyData,
    StoreData, TYPE_CERTIFICATE, TYPE_PBKDF_KEY, TYPE_PRIVATE_KEY, TYPE_SECRET_KEY,
    VerifiedObjectStore,
};
use bouncycastle_pkix::operator::mac::{
    ID_HMAC_WITH_SHA3_512, ID_HMAC_WITH_SHA512, ID_PBKDF2, PBKDF2_params,
};
use bouncycastle_pkix::operator::oid::{ID_AES256_CCM, ID_AES256_WRAP_PAD};
use bouncycastle_pkix::operator::pbe::{ID_PBES2, ID_SCRYPT, PBES2_params, scrypt_params};
use bouncycastle_pkix::operator::{AnyKeyVerifierProvider, AnyPrivateKey, CredentialStore};
use bouncycastle_pkix::pkcs::{EncryptedPrivateKeyInfo, PrivateKeyInfo};
use bouncycastle_pkix::pkcs12::PKCS12Password;
use bouncycastle_pkix::x509::{AlgorithmIdentifier, AlgorithmParameters, SubjectPublicKeyInfo};
use bouncycastle_rng::DefaultRNG;

const STORE_PASSWORD: &str = "store pässwörd";
const ENTRY_PASSWORD: &str = "entry pässwörd";

const ECDSA_WITH_SHA512: OID<'static> = oid!("1.2.840.10045.4.3.4");
const SHA512_WITH_RSA_ENCRYPTION: OID<'static> = oid!("1.2.840.113549.1.1.13");

fn from_hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn password(password: &str) -> PKCS12Password {
    PKCS12Password::new(if password == "-" { "" } else { password }).unwrap()
}

/// What `BcfksInterop.java` printed: each name with its octets.
fn parsed(printed: &str) -> HashMap<&str, Vec<u8>> {
    printed
        .lines()
        .map(|line| {
            let (name, hex) = line.split_once('=').expect("name=hex");
            (name, from_hex(hex))
        })
        .collect()
}

fn parameters<'a, T: bouncycastle_pkix::asn1::Decode<'a>>(
    algorithm: &AlgorithmIdentifier<'a>,
) -> T {
    let Some(AlgorithmParameters::Unknown(parameters)) = &algorithm.parameters else {
        panic!("no parameters")
    };
    parameters.decode_as(&Config::DER).unwrap()
}

/// That `function` is the key derivation `kdf` names, as the program writes it.
fn assert_kdf(function: &AlgorithmIdentifier<'_>, kdf: &str, key_len: u32, context: &str) {
    if let Some(p) = kdf.strip_prefix("scrypt") {
        assert_eq!(function.algorithm, ID_SCRYPT, "{context}");
        let scrypt: scrypt_params<'_> = parameters(function);
        assert_eq!(scrypt.cost_parameter, 1024, "{context}");
        assert_eq!(scrypt.block_size, 8, "{context}");
        assert_eq!(scrypt.parallelization_parameter, if p == "-p1" { 1 } else { 8 }, "{context}");
        assert_eq!(scrypt.key_length, Some(key_len), "{context}");
    } else {
        assert_eq!(function.algorithm, ID_PBKDF2, "{context}");
        let pbkdf2: PBKDF2_params<'_> = parameters(function);
        let prf = if kdf == "sha512" { ID_HMAC_WITH_SHA512 } else { ID_HMAC_WITH_SHA3_512 };
        assert_eq!(pbkdf2.prf.unwrap().algorithm, prf, "{context}");
        assert_eq!(pbkdf2.iteration_count, 2048, "{context}");
        assert_eq!(pbkdf2.key_length, Some(key_len), "{context}");
    }
}

/// Reads the store `printed` has, which was written under `cipher`, `kdf` and `integrity`,
/// and checks everything in it against what was printed beside it.
fn assert_reads(
    printed: &str,
    cipher: &str,
    kdf: &str,
    integrity: &str,
    store_password: &str,
    entry_password: &str,
) {
    let context = format!("{cipher} {kdf} {integrity}");
    let java = parsed(printed);
    let signed = !integrity.starts_with("hmac");
    assert_eq!(java.len(), if signed { 9 } else { 8 }, "{context}");
    let store = ObjectStore::from_der(&java["store"]).unwrap_or_else(|e| panic!("{context}: {e}"));

    // A signed store is encrypted under no password, and "rsa" is under the one given.
    let same_passwords = store_password == entry_password;
    let (given, entry_password) = (password(store_password), password(entry_password));
    let store_password = if signed { password("") } else { password(store_password) };
    let decryptor = BCFKSDecryptor::new(&store_password);
    let verified: VerifiedObjectStore<'_> = match &store.integrity_check {
        ObjectStoreIntegrityCheck::Mac(check) => {
            assert!(!signed, "{context}");
            let mac = if integrity == "hmac-sha512" {
                ID_HMAC_WITH_SHA512
            } else {
                ID_HMAC_WITH_SHA3_512
            };
            assert_eq!(check.mac_algorithm.algorithm, mac, "{context}");
            assert_kdf(&check.pbkd_algorithm, kdf, 64, &context);
            assert_eq!(check.mac.as_bytes().len(), 64, "{context}");
            assert_eq!(store.signature_certificates(), None, "{context}");
            let refused = store.verify_signature_with_certificates(|_| true).unwrap_err();
            assert_eq!(refused, BCFKSError::IntegrityCheckMismatch, "{context}");
            store.verify_mac(&decryptor).unwrap_or_else(|e| panic!("{context}: {e}"))
        }
        ObjectStoreIntegrityCheck::Signature(check) => {
            assert!(signed, "{context}");
            let ecdsa = integrity.starts_with("ecdsa");
            let algorithm = if ecdsa { ECDSA_WITH_SHA512 } else { SHA512_WITH_RSA_ENCRYPTION };
            assert_eq!(check.signature_algorithm.algorithm, algorithm, "{context}");
            assert_eq!(
                store.verify_mac(&decryptor).unwrap_err(),
                BCFKSError::IntegrityCheckMismatch
            );
            let chain = &java[if ecdsa { "ec-chain" } else { "rsa-chain" }];
            if integrity.ends_with("-certs") {
                let certificates = store.signature_certificates().expect("certificates");
                assert_eq!(certificates.len(), if ecdsa { 2 } else { 1 }, "{context}");
                let der = certificates.iter_der().map(Result::unwrap).collect::<Vec<_>>().concat();
                assert_eq!(&der, chain, "{context}");
                let refused = store.verify_signature_with_certificates(|_| false).unwrap_err();
                assert_eq!(refused, BCFKSError::CertificatesNotAccepted, "{context}");
                store
                    .verify_signature_with_certificates(|offered| *offered == certificates)
                    .unwrap_or_else(|e| panic!("{context}: {e}"));
            } else {
                assert_eq!(store.signature_certificates(), None, "{context}");
                let refused = store.verify_signature_with_certificates(|_| true).unwrap_err();
                assert_eq!(refused, BCFKSError::NoCertificates, "{context}");
            }
            // The other key of the store does not verify it.
            let other = SliceReader::new(&java["trusted"], &Config::DER)
                .read::<bouncycastle_pkix::x509::Certificate<'_>>()
                .unwrap();
            let other = AnyKeyVerifierProvider::from_certificate(&other).unwrap();
            assert!(
                matches!(store.verify_signature(&other), Err(BCFKSError::PKIX(_))),
                "{context}"
            );
            let spki = SubjectPublicKeyInfo::from_der(&java["sigkey"]).unwrap();
            let provider = AnyKeyVerifierProvider::from_spki(&spki).unwrap();
            store.verify_signature(&provider).unwrap_or_else(|e| panic!("{context}: {e}"))
        }
    };

    let StoreData::Encrypted(encrypted) = store.store_data().unwrap() else {
        panic!("{context}: not encrypted")
    };
    assert_eq!(encrypted.encryption_algorithm.algorithm, ID_PBES2, "{context}");
    let pbes2: PBES2_params<'_> = parameters(&encrypted.encryption_algorithm);
    let scheme = if cipher == "ccm" { ID_AES256_CCM } else { ID_AES256_WRAP_PAD };
    assert_eq!(pbes2.encryption_scheme.algorithm, scheme, "{context}");
    assert_kdf(&pbes2.key_derivation_func, kdf, 32, &context);

    let mut out = vec![0u8; verified.store_data_out_len()];
    let data =
        verified.store_data_out(&decryptor, &mut out).unwrap_or_else(|e| panic!("{context}: {e}"));
    assert_eq!(data.entries().count(), 5, "{context}");
    let entry = |alias: &str, entry_type: u32| {
        let entry = data.entry(alias).unwrap().unwrap_or_else(|| panic!("{context}: no {alias}"));
        assert_eq!(entry.entry_type, entry_type, "{context} {alias}");
        entry
    };
    let entries = decryptor.under(&entry_password);
    let given_decryptor = BCFKSDecryptor::new(&given);
    let failed = BCFKSError::PKIX(PKIXError::Cipher(SymmetricCipherError::DecryptionFailed));
    let mut key_out = vec![0u8; verified.store_data_out_len()];

    let ec = entry("ec", TYPE_PRIVATE_KEY).private_key().unwrap();
    // An entry's key is derived by PBKDF2 under HMAC with SHA-512, whatever the store's.
    let pbes2: PBES2_params<'_> = parameters(&ec.encrypted_private_key_info.encryption_algorithm);
    assert_eq!(pbes2.encryption_scheme.algorithm, scheme, "{context}");
    assert_eq!(pbes2.key_derivation_func.algorithm, ID_PBKDF2, "{context}");
    let info = ec.private_key_info_out(&entries, &mut key_out).unwrap();
    let mut encoded = vec![0u8; info.encoded_len().unwrap()];
    info.encode_out(&mut encoded).unwrap();
    assert_eq!(encoded, java["ec"], "{context}");
    let chain = ec.certificate_chain();
    assert_eq!(chain.len(), 2, "{context}");
    assert_eq!(chain.iter_der().map(Result::unwrap).collect::<Vec<_>>().concat(), java["ec-chain"]);
    if !same_passwords {
        // A wrong entry password, here the store's, opens nothing and leaves nothing.
        let refused = ec.private_key_info_out(&given_decryptor, &mut key_out).unwrap_err();
        assert_eq!(refused, failed, "{context}");
        assert!(key_out.iter().all(|octet| *octet == 0), "{context}");
    }

    let rsa = entry("rsa", TYPE_PRIVATE_KEY).private_key().unwrap();
    let info = rsa.private_key_info_out(&given_decryptor, &mut key_out).unwrap();
    let mut encoded = vec![0u8; info.encoded_len().unwrap()];
    info.encode_out(&mut encoded).unwrap();
    assert_eq!(encoded, java["rsa"], "{context}");
    assert_eq!(rsa.certificate_chain().len(), 1, "{context}");

    let trusted = entry("trusted", TYPE_CERTIFICATE);
    assert_eq!(trusted.data.as_bytes(), java["trusted"], "{context}");

    let aes = entry("aes", TYPE_SECRET_KEY).secret_key().unwrap();
    let secret = aes.secret_key_out(&entries, &mut key_out).unwrap();
    assert_eq!(secret.key_algorithm, oid!("2.16.840.1.101.3.4.1"), "{context}");
    assert_eq!(secret.key_bytes.as_bytes(), java["aes"], "{context}");

    let pbe = entry("pbe", TYPE_PBKDF_KEY).pbkd_key().unwrap();
    let key = pbe.pbkd_key_out(&entries, &mut key_out).unwrap();
    assert_eq!(key.key_algorithm.as_str(), "PBKDF2", "{context}");
    let utf16: Vec<u8> = "pbe password".encode_utf16().flat_map(u16::to_be_bytes).collect();
    assert_eq!(key.password.as_bytes(), utf16, "{context}");
    let salt: [u8; 16] = core::array::from_fn(|i| i as u8);
    assert_eq!(key.salt.as_ref().map(|salt| salt.as_bytes()), Some(&salt[..]), "{context}");
    assert_eq!(key.iteration_count, Some(1000), "{context}");
    assert_eq!(key.encoded.as_ref().map(|key| key.as_bytes()), Some(&java["pbe"][..]));
    // Read as a secret key it decrypts, is not one, and leaves nothing.
    let as_secret = pbe.as_encrypted_secret_key_data();
    let refused = as_secret.secret_key_out(&entries, &mut key_out).map(|_| ()).unwrap_err();
    assert!(matches!(refused, BCFKSError::ASN1(_)), "{context}: {refused:?}");
    assert!(key_out.iter().all(|octet| *octet == 0), "{context}");

    // The same as a credential store: the two private keys with their chains, and the
    // certificate entry.
    let passwords = [("ec", &entry_password), ("rsa", &given)];
    let credentials = BCFKSCredentialStore::from_verified(&verified, &decryptor, &passwords)
        .unwrap_or_else(|e| panic!("{context}: {e}"));
    let mut aliases = credentials.aliases().collect::<Vec<_>>();
    aliases.sort_unstable();
    assert_eq!(aliases, ["ec", "rsa"], "{context}");
    let mut visited = Vec::new();
    credentials.for_each_alias(&mut |alias| visited.push(alias.to_string())).unwrap();
    visited.sort_unstable();
    assert_eq!(visited, ["ec", "rsa"], "{context}");
    for (alias, algorithm) in
        [("ec", oid!("1.2.840.10045.2.1")), ("rsa", oid!("1.2.840.113549.1.1.1"))]
    {
        let credential = credentials.credential(alias).unwrap().expect(alias);
        assert_eq!(credential.certificates_der(), java[format!("{alias}-chain").as_str()]);
        assert_eq!(credential.key().algorithm().algorithm, algorithm, "{context}");
        assert!(credentials.key(alias).is_some(), "{context}");
    }
    assert!(credentials.credential("trusted").unwrap().is_none(), "{context}");
    assert!(credentials.key("aes").is_none(), "{context}");
    assert_eq!(credentials.certificate_aliases().collect::<Vec<_>>(), ["trusted"], "{context}");
    assert_eq!(credentials.certificate_der("trusted"), Some(&java["trusted"][..]), "{context}");
    assert_eq!(credentials.certificate_der("ec"), None, "{context}");
    let debug = format!("{credentials:?}");
    assert!(debug.contains("\"ec\"") && debug.contains("\"trusted\""), "{debug}");
    // Without the entry's password the key does not open, and there is no store.
    if !same_passwords {
        let refused = BCFKSCredentialStore::from_verified(&verified, &decryptor, &passwords[1..]);
        assert_eq!(refused.unwrap_err(), failed, "{context}");
    }
    if !signed {
        let read = BCFKSCredentialStore::from_der(&java["store"], &given);
        assert_eq!(
            read.map(|store| store.aliases().count()).ok(),
            same_passwords.then_some(2),
            "{context}"
        );
    }
}

/// The stores written ahead of time: both ciphers, each key derivation, each MAC and each
/// signature between them.
#[test]
fn stored_bc_java_stores_read() {
    let stores = [
        ("ccm", "sha3-512", "hmac-sha3-512"),
        ("kwp", "scrypt-p1", "hmac-sha512"),
        ("ccm", "scrypt", "rsa-certs"),
        ("kwp", "sha512", "ecdsa"),
    ];
    let mut read = 0;
    for (cipher, kdf, integrity) in stores {
        let path = format!(
            "{}/tests/bcfks_data/bc_java_{cipher}_{kdf}_{integrity}.txt",
            env!("CARGO_MANIFEST_DIR")
        );
        let printed = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
        assert_reads(&printed, cipher, kdf, integrity, STORE_PASSWORD, ENTRY_PASSWORD);
        read += 1;
    }
    assert_eq!(read, 4);
}

/// `legacyScryptSignedKeyStore`, as `BCFKSStoreTest.shouldParseLegacyScryptStores` has
/// it: signed with ECDSA and verified with `legacyScryptSignedKeyStorePub`, its data
/// encrypted under no password with scrypt read the older way, which nothing but the
/// decryption can find out, and holding the secret key "seckey" under "hello world".
#[test]
fn legacy_scrypt_signed_key_store() {
    let sample = |name: &str| {
        let path = format!("{}/tests/bcfks_data/{name}.der", env!("CARGO_MANIFEST_DIR"));
        std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
    };
    let (der, key) =
        (sample("legacyScryptSignedKeyStore"), sample("legacyScryptSignedKeyStorePub"));
    let store = ObjectStore::from_der(&der).unwrap();
    let spki = SubjectPublicKeyInfo::from_der(&key).unwrap();
    let verified =
        store.verify_signature(&AnyKeyVerifierProvider::from_spki(&spki).unwrap()).unwrap();
    // The certificate it came with, "CN=BCFKS Test", is of that key.
    assert_eq!(store.signature_certificates().unwrap().len(), 1);
    store.verify_signature_with_certificates(|certificates| certificates.len() == 1).unwrap();

    let (none, entry_password) = (password(""), password("hello world"));
    let decryptor = BCFKSDecryptor::new(&none);
    let mut out = vec![0u8; verified.store_data_out_len()];
    let data = verified.store_data_out(&decryptor, &mut out).unwrap();
    assert_eq!(data.integrity_algorithm.algorithm, ECDSA_WITH_SHA512);
    assert_eq!(data.entries().count(), 1);
    let entry = data.entry("seckey").unwrap().unwrap();
    let mut key_out = [0u8; 256];
    let entries = BCFKSDecryptor::new(&entry_password);
    let secret = entry.secret_key().unwrap().secret_key_out(&entries, &mut key_out).unwrap();
    let expected: [u8; 16] = core::array::from_fn(|i| i as u8);
    assert_eq!(secret.key_bytes.as_bytes(), expected);

    // A flipped bit of the signature, or of what is signed, is refused.
    for at in [der.len() - 1, 40] {
        let mut tampered = der.clone();
        tampered[at] ^= 1;
        let store = ObjectStore::from_der(&tampered).unwrap();
        let refused = store.verify_signature(&AnyKeyVerifierProvider::from_spki(&spki).unwrap());
        assert!(matches!(refused, Err(BCFKSError::PKIX(PKIXError::Signature(_)))), "{at}");
    }
}

/// What `BcfksInterop.java` prints for `args`, or `None` without a class path.
fn bc_java(args: &[&str]) -> Option<String> {
    let Ok(classpath) = std::env::var("BC_JAVA_CLASSPATH") else {
        eprintln!("BC_JAVA_CLASSPATH not set; skipping the bc-java cross-check");
        return None;
    };
    let source = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/bc_java/BcfksInterop.java");
    let output =
        Command::new("java").args(["-cp", &classpath, source]).args(args).output().expect("java");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    Some(String::from_utf8(output.stdout).unwrap().trim().to_string())
}

/// Stores bc-java writes now: each cipher under each key derivation, and under one of
/// them each MAC and signature, no store password, and one password for everything.
#[test]
fn stores_bc_java_writes_read() {
    let mut stores = Vec::new();
    for cipher in ["ccm", "kwp"] {
        for kdf in ["sha512", "sha3-512", "scrypt", "scrypt-p1"] {
            stores.push((cipher, kdf, "hmac-sha512", STORE_PASSWORD, ENTRY_PASSWORD));
        }
    }
    for integrity in ["hmac-sha3-512", "ecdsa", "ecdsa-certs", "rsa", "rsa-certs"] {
        stores.push(("ccm", "sha512", integrity, STORE_PASSWORD, ENTRY_PASSWORD));
    }
    stores.push(("kwp", "sha3-512", "hmac-sha3-512", "-", ENTRY_PASSWORD));
    stores.push(("ccm", "scrypt", "hmac-sha512", STORE_PASSWORD, STORE_PASSWORD));
    assert_eq!(stores.len(), 15);
    for (cipher, kdf, integrity, store_password, entry_password) in stores {
        let args = [cipher, kdf, integrity, store_password, entry_password];
        let Some(printed) = bc_java(&args) else { return };
        assert_reads(&printed, cipher, kdf, integrity, store_password, entry_password);
    }
}

// ---- Stores made here, loaded by bc-java ----

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// What bc-java put in `bc_java_ccm_sha3-512_hmac-sha3-512.txt`, to put in the stores made
/// here.
fn material() -> HashMap<&'static str, Vec<u8>> {
    parsed(include_str!("../bcfks_data/bc_java_ccm_sha3-512_hmac-sha3-512.txt"))
}

/// The certificates of `der`, one after another.
fn certificates(der: &[u8]) -> Vec<&[u8]> {
    let mut reader = SliceReader::new(der, &Config::DER);
    let mut all = Vec::new();
    while !reader.is_empty() {
        all.push(reader.read::<Any<'_>>().unwrap().raw());
    }
    all
}

/// The entries' creation date, and what bc-java prints for it.
fn created() -> GeneralizedTime {
    GeneralizedTime::new(2026, 12, 30, 1, 2, 3, 0).unwrap()
}
const CREATED: &str = "1798592523";

/// The alias of a certificate, outside ASCII.
const CERTIFICATE_ALIAS: &str = "сертификат ä";

/// How a store made here is derived, as the builder and as `BcfksLoad.java` take it.
#[derive(Clone, Copy)]
enum Kdf {
    Sha512(u32, usize),
    Sha3_512(u32, usize),
    Scrypt(u8, u32, u32, usize),
}

impl Kdf {
    fn protection(self) -> BCFKSProtection<'static> {
        match self {
            Kdf::Sha512(iterations, salt) => {
                BCFKSProtection::new().with_pbkdf2_iterations(iterations).with_salt_len(salt)
            }
            Kdf::Sha3_512(iterations, salt) => BCFKSProtection::new()
                .with_pbkdf2_sha3_512_iterations(iterations)
                .with_salt_len(salt),
            Kdf::Scrypt(log2_n, r, p, salt) => BCFKSProtection::new()
                .with_scrypt(ScryptParams::new(log2_n, r, p).unwrap())
                .with_salt_len(salt),
        }
    }

    fn java(self) -> String {
        match self {
            Kdf::Sha512(iterations, salt) => format!("sha512:{iterations}:{salt}"),
            Kdf::Sha3_512(iterations, salt) => format!("sha3-512:{iterations}:{salt}"),
            Kdf::Scrypt(log2_n, r, p, salt) => format!("scrypt:{}:{r}:{p}:{salt}", 1u32 << log2_n),
        }
    }
}

/// An `EncryptedPrivateKeyInfo` and an `EncryptedSecretKeyData` as the format encrypts
/// its own, under the entry password: the P-256 key and the AES key of `material`.
fn protected_keys(material: &HashMap<&str, Vec<u8>>) -> (Vec<u8>, Vec<u8>) {
    let (store_password, entry_password) = (password(STORE_PASSWORD), password(ENTRY_PASSWORD));
    let mut rng = DefaultRNG::default();
    let mut scratch = Vec::new();
    let secret = SecretKeyData {
        key_algorithm: oid!("2.16.840.1.101.3.4.1"),
        key_bytes: OctetString::new(&material["aes"]),
    };
    let der = BCFKSBuilder::new_vec_backed(&mut scratch, created())
        .with_entry_iterations(2048)
        .with_private_key(
            "ec",
            &PrivateKeyInfo::from_der(&material["ec"]).unwrap(),
            &certificates(&material["ec-chain"]),
            &entry_password,
            &mut rng,
        )
        .with_secret_key("aes", &secret, &entry_password, &mut rng)
        .finish(&store_password, BCFKSProtection::new().with_pbkdf2_iterations(2048), &mut rng)
        .unwrap();
    let decryptor = BCFKSDecryptor::new(&store_password);
    let verified = ObjectStore::from_der(&der).unwrap().verify_mac(&decryptor).unwrap();
    let mut out = vec![0u8; verified.store_data_out_len()];
    let data = verified.store_data_out(&decryptor, &mut out).unwrap();
    let key = data.entry("ec").unwrap().unwrap().private_key().unwrap();
    let secret = data.entry("aes").unwrap().unwrap().secret_key().unwrap();
    (encode_to_vec(&key.encrypted_private_key_info).unwrap(), encode_to_vec(&secret).unwrap())
}

/// A builder with every kind of entry in it: "ec", "aes", "pbe" and the two protected
/// keys under the entry password, "rsa" under the store's, and two certificates.
fn with_every_entry<'s>(
    builder: BCFKSBuilder<'s>,
    material: &HashMap<&str, Vec<u8>>,
    protected: &(Vec<u8>, Vec<u8>),
) -> BCFKSBuilder<'s> {
    let (store_password, entry_password) = (password(STORE_PASSWORD), password(ENTRY_PASSWORD));
    let mut rng = DefaultRNG::default();
    let secret = SecretKeyData {
        key_algorithm: oid!("2.16.840.1.101.3.4.1"),
        key_bytes: OctetString::new(&material["aes"]),
    };
    let pbe_password: Vec<u8> = "pbe password".encode_utf16().flat_map(u16::to_be_bytes).collect();
    let salt: [u8; 16] = core::array::from_fn(|i| i as u8);
    let pbe = PbkdKeyData {
        key_algorithm: UTF8String::new("PBKDF2"),
        password: OctetString::new(&pbe_password),
        salt: Some(OctetString::new(&salt)),
        iteration_count: Some(1000),
        encoded: Some(OctetString::new(&material["pbe"])),
    };
    let protected_secret: EncryptedSecretKeyData<'_> =
        SliceReader::new(&protected.1, &Config::DER).read().unwrap();
    builder
        .with_entry_iterations(2048)
        .with_private_key(
            "ec",
            &PrivateKeyInfo::from_der(&material["ec"]).unwrap(),
            &certificates(&material["ec-chain"]),
            &entry_password,
            &mut rng,
        )
        .with_private_key(
            "rsa",
            &PrivateKeyInfo::from_der(&material["rsa"]).unwrap(),
            &certificates(&material["rsa-chain"]),
            &store_password,
            &mut rng,
        )
        .with_certificate("trusted", &material["trusted"])
        .with_certificate(CERTIFICATE_ALIAS, &material["rsa-chain"])
        .with_secret_key("aes", &secret, &entry_password, &mut rng)
        .with_pbkd_key("pbe", &pbe, &entry_password, &mut rng)
        .with_protected_private_key(
            "ec-protected",
            &EncryptedPrivateKeyInfo::from_der(&protected.0).unwrap(),
            &certificates(&material["ec-chain"]),
        )
        .with_protected_secret_key("aes-protected", &protected_secret)
}

/// `BcfksLoad.java` over the store `der`, or `None` without a class path.
fn bc_java_loads(
    der: &[u8],
    integrity: &str,
    key_wrap: bool,
    kdf: Kdf,
    passwords: [&str; 3],
) -> Option<std::process::Output> {
    let Ok(classpath) = std::env::var("BC_JAVA_CLASSPATH") else {
        eprintln!("BC_JAVA_CLASSPATH not set; skipping the bc-java cross-check");
        return None;
    };
    let source = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/bc_java/BcfksLoad.java");
    let cipher = if key_wrap { "kwp" } else { "ccm" };
    let output = Command::new("java")
        .args(["-cp", &classpath, source, &to_hex(der), integrity, cipher, &kdf.java()])
        .args(passwords)
        .output()
        .expect("java");
    Some(output)
}

/// That `output` is bc-java's account of a store of [`with_every_entry`].
fn assert_every_entry(
    output: &std::process::Output,
    material: &HashMap<&str, Vec<u8>>,
    context: &str,
) {
    assert!(output.status.success(), "{context}: {}", String::from_utf8_lossy(&output.stderr));
    let printed = String::from_utf8(output.stdout.clone()).unwrap();
    let java: HashMap<&str, &str> =
        printed.lines().map(|line| line.split_once('=').expect("name=value")).collect();
    let hex = |name: &str| to_hex(&material[name]);
    let expected = [
        ("aliases", "8".to_string()),
        ("key.ec", hex("ec")),
        ("chain.ec", hex("ec-chain")),
        ("key.rsa", hex("rsa")),
        ("chain.rsa", hex("rsa-chain")),
        ("cert.trusted", hex("trusted")),
        (&format!("cert.{CERTIFICATE_ALIAS}")[..], hex("rsa-chain")),
        ("secret.aes", hex("aes")),
        ("algorithm.aes", "AES".to_string()),
        ("secret.pbe", hex("pbe")),
        ("algorithm.pbe", "PBKDF2".to_string()),
        ("key.ec-protected", hex("ec")),
        ("chain.ec-protected", hex("ec-chain")),
        ("secret.aes-protected", hex("aes")),
        ("algorithm.aes-protected", "AES".to_string()),
    ];
    for (name, value) in &expected {
        assert_eq!(java.get(name).copied(), Some(&value[..]), "{context}: {name}");
    }
    let aliases =
        ["ec", "rsa", "trusted", CERTIFICATE_ALIAS, "aes", "pbe", "ec-protected", "aes-protected"];
    for alias in aliases {
        assert_eq!(java.get(&format!("date.{alias}")[..]).copied(), Some(CREATED), "{context}");
    }
    assert_eq!(java.len(), expected.len() + aliases.len(), "{context}: {printed}");
}

/// bc-java loads the stores made here under a password, with `KeyStore.load(stream,
/// password)` and with a `BCFKSLoadStoreParameter` naming each store's configuration:
/// both ciphers under each key derivation, both MACs, bc-java's defaults, and an empty
/// store. It lists every alias, recovers every key and chain, and refuses a wrong store
/// password and a wrong entry password.
#[test]
fn stores_made_here_load_in_bc_java() {
    let material = material();
    let protected = protected_keys(&material);
    let passwords = [STORE_PASSWORD, ENTRY_PASSWORD, STORE_PASSWORD];
    let mut stores = Vec::new();
    for key_wrap in [false, true] {
        for kdf in [
            Kdf::Sha512(2048, 64),
            Kdf::Sha3_512(2048, 32),
            // p as bc-java writes it by default, and as it is told to.
            Kdf::Scrypt(10, 8, 8, 16),
            Kdf::Scrypt(10, 8, 1, 20),
        ] {
            stores.push((key_wrap, kdf, false));
        }
    }
    stores.push((false, Kdf::Sha512(2048, 64), true));
    stores.push((true, Kdf::Scrypt(10, 8, 1, 16), true));
    // What the builder writes when told nothing, but for the entries' iterations.
    stores.push((false, Kdf::Sha512(51200, 64), false));
    assert_eq!(stores.len(), 11);

    let mut loaded = 0;
    for (key_wrap, kdf, sha3_mac) in stores {
        let context = format!("{key_wrap} {} {sha3_mac}", kdf.java());
        let mut rng = DefaultRNG::default();
        let mut scratch = Vec::new();
        let mut builder = BCFKSBuilder::new_vec_backed(&mut scratch, created());
        if key_wrap {
            builder = builder.with_key_wrap();
        }
        let mut protection = kdf.protection();
        if sha3_mac {
            protection = protection.with_hmac_sha3_512();
        }
        let der = with_every_entry(builder, &material, &protected)
            .finish(&password(STORE_PASSWORD), protection, &mut rng)
            .unwrap();
        let integrity = if sha3_mac { "hmac-sha3-512" } else { "hmac-sha512" };
        let Some(output) = bc_java_loads(&der, integrity, key_wrap, kdf, passwords) else { return };
        assert_every_entry(&output, &material, &context);
        loaded += 1;

        if loaded == 1 {
            // A wrong store password, a wrong entry password, and a configuration that
            // is not the store's.
            for (wrong, kdf, what) in [
                ([ENTRY_PASSWORD, ENTRY_PASSWORD, STORE_PASSWORD], kdf, "store password"),
                (["-", ENTRY_PASSWORD, STORE_PASSWORD], kdf, "store password"),
                ([STORE_PASSWORD, STORE_PASSWORD, STORE_PASSWORD], kdf, "entry password"),
                ([STORE_PASSWORD, ENTRY_PASSWORD, ENTRY_PASSWORD], kdf, "entry password"),
                (passwords, Kdf::Sha512(2049, 64), "configuration"),
            ] {
                let refused = bc_java_loads(&der, integrity, key_wrap, kdf, wrong).unwrap();
                assert!(!refused.status.success(), "bc-java took a wrong {what}");
            }
            // A changed octet of the encrypted data.
            let mut changed = der.clone();
            changed[der.len() / 2] ^= 1;
            let refused = bc_java_loads(&changed, integrity, key_wrap, kdf, passwords).unwrap();
            assert!(!refused.status.success(), "bc-java took a changed store");
        }
    }

    // bc-java's defaults for everything, the entries' 51200 iterations among them.
    let mut rng = DefaultRNG::default();
    let mut scratch = Vec::new();
    let secret = SecretKeyData {
        key_algorithm: oid!("2.16.840.1.101.3.4.1"),
        key_bytes: OctetString::new(&material["aes"]),
    };
    let der = BCFKSBuilder::new_vec_backed(&mut scratch, created())
        .with_secret_key("aes", &secret, &password(ENTRY_PASSWORD), &mut rng)
        .finish(&password(STORE_PASSWORD), BCFKSProtection::new(), &mut rng)
        .unwrap();
    let default = Kdf::Sha512(51200, 64);
    let output = bc_java_loads(&der, "hmac-sha512", false, default, passwords).unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let printed = String::from_utf8(output.stdout).unwrap();
    let aes = format!("secret.aes={}", to_hex(&material["aes"]));
    assert_eq!(
        printed.lines().collect::<Vec<_>>(),
        ["aliases=1", &format!("date.aes={CREATED}")[..], &aes[..], "algorithm.aes=AES"]
    );

    // An empty store.
    let mut scratch = Vec::new();
    let der = BCFKSBuilder::new_vec_backed(&mut scratch, created())
        .finish(&password(STORE_PASSWORD), BCFKSProtection::new(), &mut rng)
        .unwrap();
    let output = bc_java_loads(&der, "hmac-sha512", false, default, passwords).unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert_eq!(String::from_utf8(output.stdout).unwrap().trim(), "aliases=0");
    eprintln!("bc-java loaded {} stores made here", loaded + 2);
}

/// bc-java verifies the signed stores made here, ECDSA's and RSA's, under the signer's
/// public key and, where the store has the signer's certificates, under a validator of
/// them, and then finds everything in them; it refuses each under another key, and under
/// a validator that expects another certificate.
#[test]
fn signed_stores_made_here_verify_in_bc_java() {
    let material = material();
    let protected = protected_keys(&material);
    // A signed store has no password of its own: bc-java is given none.
    let passwords = ["-", ENTRY_PASSWORD, STORE_PASSWORD];
    let spki = |chain: &str| {
        let certificate = certificates(&material[chain])[0];
        let certificate = bouncycastle_pkix::x509::Certificate::from_der(certificate).unwrap();
        to_hex(&encode_to_vec(&certificate.tbs_certificate.value.subject_public_key_info).unwrap())
    };
    let mut verified = 0;
    for (rsa, with_certificates, key_wrap, kdf) in [
        (false, false, false, Kdf::Sha512(2048, 64)),
        (false, true, true, Kdf::Scrypt(10, 8, 8, 16)),
        (true, false, true, Kdf::Sha3_512(2048, 64)),
        (true, true, false, Kdf::Scrypt(10, 8, 1, 16)),
    ] {
        let context = format!("{rsa} {with_certificates} {}", kdf.java());
        let (key, chain, other_chain, name) = if rsa {
            ("rsa", "rsa-chain", "ec-chain", "rsa")
        } else {
            ("ec", "ec-chain", "rsa-chain", "ecdsa")
        };
        let info = PrivateKeyInfo::from_der(&material[key]).unwrap();
        let signing_key = AnyPrivateKey::from_private_key_info(&info).unwrap();
        let mut algorithm = AlgorithmIdentifier::new(if rsa {
            SHA512_WITH_RSA_ENCRYPTION
        } else {
            ECDSA_WITH_SHA512
        });
        if rsa {
            algorithm.parameters = Some(AlgorithmParameters::Null(Null));
        }
        let mut signing_rng = DefaultRNG::default();
        let signer = signing_key.signer(&algorithm, &mut signing_rng, &mut []).unwrap();
        let signer_certificates =
            if with_certificates { certificates(&material[chain]) } else { Vec::new() };

        let mut rng = DefaultRNG::default();
        let mut scratch = Vec::new();
        let mut builder = BCFKSBuilder::new_vec_backed(&mut scratch, created());
        if key_wrap {
            builder = builder.with_key_wrap();
        }
        let der = with_every_entry(builder, &material, &protected)
            .finish_signed(signer, &signer_certificates, kdf.protection(), &mut rng)
            .unwrap();

        // Under the signer's key, and not under the other's (of the other algorithm, and
        // for ECDSA the CA's, of the same).
        let right = format!("{name}:{}", spki(chain));
        let Some(output) = bc_java_loads(&der, &right, key_wrap, kdf, passwords) else { return };
        assert_every_entry(&output, &material, &context);
        let mut wrong =
            vec![format!("{}:{}", if rsa { "ecdsa" } else { "rsa" }, spki(other_chain))];
        if !rsa {
            let ca = bouncycastle_pkix::x509::Certificate::from_der(&material["trusted"]).unwrap();
            let ca = encode_to_vec(&ca.tbs_certificate.value.subject_public_key_info).unwrap();
            wrong.push(format!("ecdsa:{}", to_hex(&ca)));
        }
        for wrong in wrong {
            let refused = bc_java_loads(&der, &wrong, key_wrap, kdf, passwords).unwrap();
            assert!(!refused.status.success(), "{context}: bc-java verified under another key");
        }
        // A changed octet of what is signed.
        let mut changed = der.clone();
        changed[der.len() / 3] ^= 1;
        let refused = bc_java_loads(&changed, &right, key_wrap, kdf, passwords).unwrap();
        assert!(!refused.status.success(), "{context}: bc-java took a changed store");

        // Under the certificates the store has, accepted by their first.
        let first = to_hex(certificates(&material[chain])[0]);
        let by_certificates = format!("{name}-certs:{first}");
        let output = bc_java_loads(&der, &by_certificates, key_wrap, kdf, passwords).unwrap();
        if with_certificates {
            assert_every_entry(&output, &material, &context);
            let other = format!("{name}-certs:{}", to_hex(&material["trusted"]));
            let refused = bc_java_loads(&der, &other, key_wrap, kdf, passwords).unwrap();
            assert!(!refused.status.success(), "{context}: bc-java accepted another certificate");
        } else {
            // "validator specified but no certifcates in store"
            assert!(!output.status.success(), "{context}: no certificates to accept");
        }
        verified += 1;
    }
    eprintln!("bc-java verified {verified} signed stores made here");
}
