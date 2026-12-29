//! BCFKS key stores bc-java wrote, read here: the signed store of its `BCFKSStoreTest.java`
//! (see `bcfks_samples.rs`); the four `tests/bcfks_data/bc_java_*.txt`, which are what
//! `tests/bc_java/BcfksInterop.java` printed under bc-java 1.88-SNAPSHOT (commit
//! 6750ab22e0), named by its first three arguments, the passwords being those below; and,
//! when `BC_JAVA_CLASSPATH` names its provider and util jars and `java` (11 or later,
//! which runs a source file) is on the path, stores that program writes as the test runs.
#![cfg(all(feature = "bcfks", feature = "std", feature = "ecdsa", feature = "rsa"))]

use std::collections::HashMap;
use std::process::Command;

use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{Config, OID, SliceReader, oid};
use bouncycastle_pkix::bcfks::{
    BCFKSCredentialStore, BCFKSDecryptor, BCFKSError, ObjectStore, ObjectStoreIntegrityCheck,
    StoreData, TYPE_CERTIFICATE, TYPE_PBKDF_KEY, TYPE_PRIVATE_KEY, TYPE_SECRET_KEY,
    VerifiedObjectStore,
};
use bouncycastle_pkix::operator::mac::{
    ID_HMAC_WITH_SHA3_512, ID_HMAC_WITH_SHA512, ID_PBKDF2, PBKDF2_params,
};
use bouncycastle_pkix::operator::oid::{ID_AES256_CCM, ID_AES256_WRAP_PAD};
use bouncycastle_pkix::operator::pbe::{ID_PBES2, ID_SCRYPT, PBES2_params, scrypt_params};
use bouncycastle_pkix::operator::{AnyKeyVerifierProvider, CredentialStore};
use bouncycastle_pkix::pkcs12::PKCS12Password;
use bouncycastle_pkix::x509::{AlgorithmIdentifier, AlgorithmParameters, SubjectPublicKeyInfo};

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
