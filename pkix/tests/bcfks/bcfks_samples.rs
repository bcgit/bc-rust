//! The five BCFKS key stores of bc-java's `BCFKSStoreTest.java`
//! (`prov/src/test/java/org/bouncycastle/jce/provider/test`, commit 6750ab22e0) read, with
//! what that test expects of each: `tests/bcfks_data/*.der` is the Base64 of its
//! `legacyScryptKeyStore` (line 87), `legacyScryptSignedKeyStore` (96),
//! `legacyScryptSignedKeyStorePub` (108), `kwpKeyStore` (115), `oldKeyStoreNoPW` (151),
//! `oldKeyStore` (174) and `trustedCertData` (78), and its `testPassword` is "hello world".
//!
//! Nothing here allocates in the library: it runs with the `bcfks` feature alone.
#![cfg(feature = "bcfks")]

use bouncycastle_core::errors::{MACError, SymmetricCipherError};
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{GeneralizedTime, oid};
use bouncycastle_pkix::bcfks::{
    BCFKSDecryptor, BCFKSError, ObjectData, ObjectStore, ObjectStoreData, TYPE_CERTIFICATE,
    TYPE_PRIVATE_KEY, TYPE_SECRET_KEY,
};
use bouncycastle_pkix::operator::mac::ID_HMAC_WITH_SHA512;
use bouncycastle_pkix::pkcs12::PKCS12Password;

const LEGACY_SCRYPT: &[u8] = include_bytes!("../bcfks_data/legacyScryptKeyStore.der");
const KWP: &[u8] = include_bytes!("../bcfks_data/kwpKeyStore.der");
const OLD_NO_PW: &[u8] = include_bytes!("../bcfks_data/oldKeyStoreNoPW.der");
const OLD: &[u8] = include_bytes!("../bcfks_data/oldKeyStore.der");
const TRUSTED_CERT: &[u8] = include_bytes!("../bcfks_data/trustedCertData.der");

const TEST_PASSWORD: &str = "hello world";

/// What scrypt needs for N = 1024 and r = p = 8, and to spare.
const SCRYPT_MEMORY: usize = 2 << 20;

fn password(password: &str) -> PKCS12Password {
    PKCS12Password::new(password).unwrap()
}

fn time(year: u16, month: u8, day: u8, hour: u8, minute: u8, second: u8) -> GeneralizedTime {
    GeneralizedTime::new(year, month, day, hour, minute, second, 0).unwrap()
}

/// The data of the store `der`, whose MAC verifies under `decryptor`, in `out`.
fn opened<'o>(
    der: &[u8],
    decryptor: &BCFKSDecryptor<'_>,
    out: &'o mut [u8],
) -> ObjectStoreData<'o> {
    let verified = ObjectStore::from_der(der).unwrap().verify_mac(decryptor).unwrap();
    assert!(verified.store_data_out_len() <= out.len());
    let data = verified.store_data_out(decryptor, out).unwrap();
    assert_eq!(data.version, 1);
    assert_eq!(data.integrity_algorithm.algorithm, ID_HMAC_WITH_SHA512);
    assert_eq!(data.comment, None);
    data
}

fn entry<'a>(data: &ObjectStoreData<'a>, alias: &str, entry_type: u32) -> ObjectData<'a> {
    let entry = data.entry(alias).unwrap().unwrap_or_else(|| panic!("no {alias}"));
    assert_eq!(entry.entry_type, entry_type, "{alias}");
    assert_eq!(entry.comment, None, "{alias}");
    entry
}

/// The secret key under `alias`, which is of `algorithm` and opens under `entry_password`
/// and not under `wrong`.
fn assert_secret_key(
    data: &ObjectStoreData<'_>,
    alias: &str,
    entry_password: &str,
    wrong: &str,
    algorithm: bouncycastle_pkix::asn1::OID<'_>,
    key: &[u8],
) {
    let encrypted = entry(data, alias, TYPE_SECRET_KEY).secret_key().unwrap();
    let mut out = [0u8; 256];
    let (right, wrong) = (password(entry_password), password(wrong));
    let secret = encrypted.secret_key_out(&BCFKSDecryptor::new(&right), &mut out).unwrap();
    assert_eq!(secret.key_algorithm, algorithm, "{alias}");
    assert_eq!(secret.key_bytes.as_bytes(), key, "{alias}");
    let refused = encrypted.secret_key_out(&BCFKSDecryptor::new(&wrong), &mut out).unwrap_err();
    let failed = PKIXError::Cipher(SymmetricCipherError::DecryptionFailed);
    assert_eq!(refused, BCFKSError::PKIX(failed), "{alias}");
    assert_eq!(out, [0u8; 256], "{alias}");
}

/// `kwpKeyStore`, as `BCFKSStoreTest.shouldParseKWPKeyStore` has it: four entries, the
/// two secret keys under their own passwords, an RSA key with two certificates and a
/// trusted certificate. Its entries are encrypted with the key wrap with padding.
#[test]
fn kwp_key_store() {
    let store_password = password(TEST_PASSWORD);
    let decryptor = BCFKSDecryptor::new(&store_password);
    let mut out = [0u8; KWP.len()];
    let data = opened(KWP, &decryptor, &mut out);
    assert_eq!(data.creation_date, time(2018, 5, 27, 10, 50, 3));
    assert_eq!(data.last_modified_date, time(2018, 5, 27, 10, 50, 3));
    assert_eq!(data.entries().count(), 4);
    let mut aliases = [""; 4];
    for (alias, entry) in aliases.iter_mut().zip(data.entries()) {
        *alias = entry.unwrap().identifier.as_str();
    }
    assert_eq!(aliases, ["privkey", "trusted", "secret2", "secret1"]);

    // DESede is OIW's desEDE, and AES of any size NIST's aes arc.
    let ede = [1, 1, 2, 2, 4, 4, 7, 7, 8, 8, 0xb, 0xb, 0xd, 0xd, 0xe, 0xe];
    assert_secret_key(&data, "secret2", "secretPwd2", "secretPwd1", oid!("1.3.14.3.2.17"), &ede);
    let mut aes = [0u8; 32];
    aes.iter_mut().enumerate().for_each(|(i, octet)| *octet = (i % 16) as u8);
    let aes_arc = oid!("2.16.840.1.101.3.4.1");
    assert_secret_key(&data, "secret1", "secretPwd1", TEST_PASSWORD, aes_arc, &aes);

    let key = entry(&data, "privkey", TYPE_PRIVATE_KEY).private_key().unwrap();
    assert_eq!(key.certificate_chain().len(), 2);
    assert_eq!(key.certificate_chain().iter().filter(Result::is_ok).count(), 2);
    let mut key_out = [0u8; 512];
    let info = key.private_key_info_out(&decryptor, &mut key_out).unwrap();
    // rsaEncryption, with a modulus of 512 bits.
    assert_eq!(info.private_key_algorithm.algorithm, oid!("1.2.840.113549.1.1.1"));
    let rsa = info.private_key.as_bytes();
    assert_eq!(rsa[..12], [0x30, 0x82, 0x01, 0x39, 2, 1, 0, 2, 0x41, 0, 0xba, 0x45]);
    assert_eq!(rsa.len(), 317);

    let trusted = entry(&data, "trusted", TYPE_CERTIFICATE);
    assert_eq!(trusted.data.as_bytes(), TRUSTED_CERT);
    assert_eq!(trusted.certificate().unwrap().tbs_raw(), &TRUSTED_CERT[4..4 + 426]);
    assert_eq!(trusted.private_key().unwrap_err(), BCFKSError::TypeMismatch);
    assert_eq!(trusted.secret_key().unwrap_err(), BCFKSError::TypeMismatch);
    assert_eq!(trusted.pbkd_key().unwrap_err(), BCFKSError::TypeMismatch);
    assert_eq!(key_entry_as_certificate(&data), BCFKSError::TypeMismatch);
    assert!(data.entry("unknown").unwrap().is_none());
}

fn key_entry_as_certificate(data: &ObjectStoreData<'_>) -> BCFKSError {
    data.entry("privkey").unwrap().unwrap().certificate().unwrap_err()
}

/// `oldKeyStore` and `oldKeyStoreNoPW`, as `BCFKSStoreTest.shouldParseOldStores` has
/// them: one RSA key, "privkey", with two certificates, under "hello world" and under no
/// password at all, which is the empty one here.
#[test]
fn old_key_stores() {
    for (der, store_password, modulus) in
        [(OLD, TEST_PASSWORD, [0xa5, 0x5a, 0x44]), (OLD_NO_PW, "", [0xa5, 0x5a, 0x44])]
    {
        let store_password = password(store_password);
        let decryptor = BCFKSDecryptor::new(&store_password);
        let mut out = [0u8; OLD.len()];
        let data = opened(der, &decryptor, &mut out);
        assert_eq!(data.creation_date, time(2018, 8, 4, 7, 22, 48));
        assert_eq!(data.entries().count(), 1);
        let entry = entry(&data, "privkey", TYPE_PRIVATE_KEY);
        assert_eq!(entry.last_modified_date, time(2018, 8, 4, 7, 22, 48));
        let key = entry.private_key().unwrap();
        assert_eq!(key.certificate_chain().len(), 2);
        let mut key_out = [0u8; 512];
        let info = key.private_key_info_out(&decryptor, &mut key_out).unwrap();
        assert_eq!(info.private_key_algorithm.algorithm, oid!("1.2.840.113549.1.1.1"));
        assert_eq!(info.private_key.as_bytes()[10..13], modulus);
    }
}

/// The two old stores differ in their password alone, and neither opens under the
/// other's: the MAC is what refuses.
#[test]
fn a_wrong_store_password_is_a_mac_failure() {
    let failed = BCFKSError::PKIX(PKIXError::MAC(MACError::VerificationFailed));
    for (der, wrong) in [(OLD, ""), (OLD_NO_PW, TEST_PASSWORD), (KWP, "hello World")] {
        let wrong = password(wrong);
        let store = ObjectStore::from_der(der).unwrap();
        assert_eq!(store.verify_mac(&BCFKSDecryptor::new(&wrong)).unwrap_err(), failed);
    }
}

/// `legacyScryptKeyStore`, as `BCFKSStoreTest.shouldParseLegacyScryptStores` has it: a
/// store bc-java 1.86 wrote with N = 1024, r = 8 and p = 1 and derived with p = 8, holding
/// the secret key "seckey". scrypt runs in memory the caller lends.
#[test]
fn legacy_scrypt_key_store() {
    let store_password = password(TEST_PASSWORD);
    let mut memory = std::vec![0u8; SCRYPT_MEMORY];
    let decryptor = BCFKSDecryptor::new(&store_password).with_scrypt_memory(&mut memory);
    let mut out = [0u8; LEGACY_SCRYPT.len()];
    let data = opened(LEGACY_SCRYPT, &decryptor, &mut out);
    assert_eq!(data.creation_date, time(2026, 9, 15, 23, 39, 2));
    assert_eq!(data.last_modified_date, time(2026, 9, 15, 23, 39, 3));
    assert_eq!(data.entries().count(), 1);
    let key: [u8; 16] = core::array::from_fn(|i| i as u8);
    let aes_arc = oid!("2.16.840.1.101.3.4.1");
    assert_secret_key(&data, "seckey", TEST_PASSWORD, "hello world ", aes_arc, &key);
}

/// Without the `alloc` feature scrypt has only what it is lent: with nothing lent, or too
/// little, the store is refused before anything is derived.
#[cfg(not(feature = "alloc"))]
#[test]
fn scrypt_is_refused_without_memory() {
    let store_password = password(TEST_PASSWORD);
    let refused = BCFKSError::PKIX(PKIXError::NotAcceptedByPolicy);
    let store = ObjectStore::from_der(LEGACY_SCRYPT).unwrap();
    assert_eq!(store.verify_mac(&BCFKSDecryptor::new(&store_password)).unwrap_err(), refused);
    let mut memory = [0u8; 1 << 16];
    let decryptor = BCFKSDecryptor::new(&store_password).with_scrypt_memory(&mut memory);
    assert_eq!(store.verify_mac(&decryptor).unwrap_err(), refused);
}
