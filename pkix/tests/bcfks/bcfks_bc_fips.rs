//! BCFKS key stores the Bouncy Castle FIPS Java provider wrote (bc-fips-2.1.4.jar, SHA-256
//! 66b256d9209d1ae938b3cff74316d365477f056b5e10af63303b1d17880946a8), read here:
//! `tests/bcfks_data/bc_fips_2.1.4_default.txt` is a store `keytool` wrote with the provider
//! at its defaults, and `bc_fips_2.1.4_kwp_sha3-512_hmac-sha3-512.txt` the same entries
//! stored again by the provider under the algorithms it names, each as
//! `tests/bc_java/BcfksFipsSamples.java` printed it, with what is in it. That file has the
//! commands.
#![cfg(all(feature = "bcfks", feature = "std", feature = "ecdsa", feature = "rsa"))]

use std::collections::HashMap;

use bouncycastle_core::errors::SymmetricCipherError;
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{Config, OID, oid};
use bouncycastle_pkix::bcfks::{
    BCFKSCredentialStore, BCFKSDecryptor, BCFKSError, ObjectStore, ObjectStoreIntegrityCheck,
    StoreData, TYPE_CERTIFICATE, TYPE_PRIVATE_KEY, TYPE_SECRET_KEY,
};
use bouncycastle_pkix::operator::CredentialStore;
use bouncycastle_pkix::operator::mac::{
    ID_HMAC_WITH_SHA3_512, ID_HMAC_WITH_SHA512, ID_PBKDF2, PBKDF2_params,
};
use bouncycastle_pkix::operator::oid::{ID_AES256_CCM, ID_AES256_WRAP_PAD};
use bouncycastle_pkix::operator::pbe::{ID_PBES2, PBES2_params};
use bouncycastle_pkix::pkcs12::PKCS12Password;
use bouncycastle_pkix::x509::{AlgorithmIdentifier, AlgorithmParameters};

const STORE_PASSWORD: &str = "storePassword";
const ENTRY_PASSWORD: &str = "entryPassword";

/// What `BcfksFipsSamples.java` printed: each name with its octets.
fn parsed(printed: &str) -> HashMap<&str, Vec<u8>> {
    let from_hex = |s: &str| {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    };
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

/// That `function` is PBKDF2 under `prf` at `iterations`, for a key of `key_len` octets.
fn assert_pbkdf2(function: &AlgorithmIdentifier<'_>, prf: &OID<'_>, iterations: u32, key_len: u32) {
    assert_eq!(function.algorithm, ID_PBKDF2);
    let pbkdf2: PBKDF2_params<'_> = parameters(function);
    assert_eq!(pbkdf2.prf.unwrap().algorithm, *prf);
    assert_eq!(pbkdf2.iteration_count, iterations);
    assert_eq!(pbkdf2.key_length, Some(key_len));
}

/// Reads the store in `tests/bcfks_data/<file>`, which is under `scheme` with its keys
/// derived by PBKDF2 under `prf` at `iterations` and its MAC `mac`, and checks everything
/// in it against what was printed beside it. `ec_as_generated` is that the P-256 key is
/// in the store as keytool's generator encoded it.
fn assert_reads(
    file: &str,
    scheme: &OID<'_>,
    prf: &OID<'_>,
    mac: &OID<'_>,
    iterations: u32,
    ec_as_generated: bool,
) {
    let path = format!("{}/tests/bcfks_data/{file}", env!("CARGO_MANIFEST_DIR"));
    let printed = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let java = parsed(&printed);
    assert_eq!(java.len(), 7, "{file}");
    let store = ObjectStore::from_der(&java["store"]).unwrap();

    let ObjectStoreIntegrityCheck::Mac(check) = &store.integrity_check else {
        panic!("{file}: not under a MAC")
    };
    assert_eq!(check.mac_algorithm.algorithm, *mac, "{file}");
    assert_pbkdf2(&check.pbkd_algorithm, prf, iterations, 64);
    let StoreData::Encrypted(encrypted) = store.store_data().unwrap() else {
        panic!("{file}: not encrypted")
    };
    assert_eq!(encrypted.encryption_algorithm.algorithm, ID_PBES2, "{file}");
    let pbes2: PBES2_params<'_> = parameters(&encrypted.encryption_algorithm);
    assert_eq!(pbes2.encryption_scheme.algorithm, *scheme, "{file}");
    assert_pbkdf2(&pbes2.key_derivation_func, prf, iterations, 32);

    let (store_password, entry_password) = (
        PKCS12Password::new(STORE_PASSWORD).unwrap(),
        PKCS12Password::new(ENTRY_PASSWORD).unwrap(),
    );
    let wrong = BCFKSDecryptor::new(&entry_password);
    assert_eq!(
        store.verify_mac(&wrong).unwrap_err(),
        BCFKSError::PKIX(PKIXError::MAC(bouncycastle_core::errors::MACError::VerificationFailed)),
        "{file}"
    );
    let decryptor = BCFKSDecryptor::new(&store_password);
    let verified = store.verify_mac(&decryptor).unwrap();
    let mut out = vec![0u8; verified.store_data_out_len()];
    let data = verified.store_data_out(&decryptor, &mut out).unwrap();
    assert_eq!(data.entries().count(), 4, "{file}");
    let entry = |alias: &str, entry_type: u32| {
        let entry = data.entry(alias).unwrap().unwrap_or_else(|| panic!("{file}: no {alias}"));
        assert_eq!(entry.entry_type, entry_type, "{file} {alias}");
        entry
    };
    let entries = decryptor.under(&entry_password);
    let failed = BCFKSError::PKIX(PKIXError::Cipher(SymmetricCipherError::DecryptionFailed));
    let mut key_out = vec![0u8; verified.store_data_out_len()];

    // "ec" is under the store's password and "rsa" under the entry password, each with
    // the one certificate keytool made for it.
    for (alias, own, other) in [
        ("ec", &decryptor.under(&store_password), &entries),
        ("rsa", &entries, &decryptor.under(&store_password)),
    ] {
        let key = entry(alias, TYPE_PRIVATE_KEY).private_key().unwrap();
        let info = key.private_key_info_out(own, &mut key_out).unwrap();
        let mut encoded = vec![0u8; info.encoded_len().unwrap()];
        info.encode_out(&mut encoded).unwrap();
        if alias == "ec" && ec_as_generated {
            // The store holds the key as keytool's generator encoded it, an ECPrivateKey
            // of the version and the scalar; the provider's own encoding, printed beside
            // it, adds the curve again inside. The scalar is the same.
            assert_eq!(encoded.len(), 67, "{file}");
            // An OCTET STRING of 39 octets: SEQUENCE { INTEGER 1, OCTET STRING (32) }.
            assert_eq!(encoded[26..33], [0x04, 0x27, 0x30, 0x25, 0x02, 0x01, 0x01], "{file}");
            assert_eq!(encoded[5..26], java[alias][5..26], "{file}: the algorithm");
            assert_eq!(encoded[33..], java[alias][33..67], "{file}: the scalar");
        } else {
            assert_eq!(encoded, java[alias], "{file} {alias}");
        }
        let chain = key.certificate_chain();
        assert_eq!(chain.len(), 1, "{file} {alias}");
        assert_eq!(
            chain.iter_der().map(Result::unwrap).collect::<Vec<_>>().concat(),
            java[format!("{alias}-chain").as_str()],
            "{file} {alias}"
        );
        assert_eq!(key.private_key_info_out(other, &mut key_out).unwrap_err(), failed, "{file}");
        assert!(key_out.iter().all(|octet| *octet == 0), "{file} {alias}");
    }

    let trusted = entry("trusted", TYPE_CERTIFICATE);
    assert_eq!(trusted.data.as_bytes(), java["trusted"], "{file}");
    assert_eq!(java["trusted"], java["rsa-chain"], "{file}");

    let aes = entry("aes", TYPE_SECRET_KEY).secret_key().unwrap();
    let secret = aes.secret_key_out(&entries, &mut key_out).unwrap();
    assert_eq!(secret.key_algorithm, oid!("2.16.840.1.101.3.4.1"), "{file}");
    assert_eq!(secret.key_bytes.as_bytes(), java["aes"], "{file}");
    assert_eq!(java["aes"].len(), 32, "{file}");

    // As a credential store: the two private keys, and the certificate entry.
    let passwords = [("rsa", &entry_password)];
    let credentials =
        BCFKSCredentialStore::from_verified(&verified, &decryptor, &passwords).unwrap();
    let mut aliases = credentials.aliases().collect::<Vec<_>>();
    aliases.sort_unstable();
    assert_eq!(aliases, ["ec", "rsa"], "{file}");
    for alias in ["ec", "rsa"] {
        let credential = credentials.credential(alias).unwrap().expect(alias);
        assert_eq!(credential.certificates_der(), java[format!("{alias}-chain").as_str()]);
    }
    assert_eq!(credentials.certificate_aliases().collect::<Vec<_>>(), ["trusted"], "{file}");
    assert_eq!(credentials.certificate_der("trusted"), Some(&java["trusted"][..]), "{file}");
}

/// The store `keytool` wrote with the provider's defaults: PBKDF2 under HMAC with SHA-512
/// at 16384 iterations, AES-256 in CCM and HMAC with SHA-512.
#[test]
fn a_store_keytool_wrote_at_the_fips_provider_defaults_reads() {
    assert_reads(
        "bc_fips_2.1.4_default.txt",
        &ID_AES256_CCM,
        &ID_HMAC_WITH_SHA512,
        &ID_HMAC_WITH_SHA512,
        16384,
        true,
    );
}

/// The same entries stored again by the provider with the key wrap with padding and
/// SHA3-512 for both HMACs, at 2048 iterations.
#[test]
fn a_store_the_fips_provider_wrote_under_the_key_wrap_and_sha3_reads() {
    assert_reads(
        "bc_fips_2.1.4_kwp_sha3-512_hmac-sha3-512.txt",
        &ID_AES256_WRAP_PAD,
        &ID_HMAC_WITH_SHA3_512,
        &ID_HMAC_WITH_SHA3_512,
        2048,
        false,
    );
}
