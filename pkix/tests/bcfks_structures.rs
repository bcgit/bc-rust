//! The outer structures of the five BCFKS key stores of bc-java's `BCFKSStoreTest.java`
//! (`prov/src/test/java/org/bouncycastle/jce/provider/test`, commit 6750ab22e0), which are
//! `tests/bcfks_data/*KeyStore*.der`, decoded from its Base64: `legacyScryptKeyStore` (line
//! 87), `legacyScryptSignedKeyStore` (96), `kwpKeyStore` (115), `oldKeyStoreNoPW` (151) and
//! `oldKeyStore` (174).
#![cfg(all(feature = "bcfks", feature = "std"))]

use bouncycastle_pkix::asn1::{ErrorKind, encode_to_slice, oid};
use bouncycastle_pkix::bcfks::{ObjectStore, ObjectStoreIntegrityCheck, StoreData};
use bouncycastle_pkix::operator::mac::{ID_HMAC_WITH_SHA512, ID_PBKDF2};
use bouncycastle_pkix::operator::pbe::{ID_PBES2, ID_SCRYPT};

fn sample(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/bcfks_data/{name}.der", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

const SAMPLES: [(&str, usize); 5] = [
    ("legacyScryptKeyStore", 554),
    ("legacyScryptSignedKeyStore", 805),
    ("kwpKeyStore", 2561),
    ("oldKeyStoreNoPW", 1538),
    ("oldKeyStore", 1538),
];

/// Each sample decodes, and encodes to the octets it was read from.
#[test]
fn the_samples_round_trip() {
    for (name, len) in SAMPLES {
        let der = sample(name);
        assert_eq!(der.len(), len, "{name}");
        let store = ObjectStore::from_der(&der).unwrap_or_else(|e| panic!("{name}: {e}"));
        let mut out = vec![0u8; der.len()];
        assert_eq!(encode_to_slice(&store, &mut out).unwrap(), der, "{name}");
        let StoreData::Encrypted(data) = store.store_data().unwrap() else {
            panic!("{name}: not encrypted")
        };
        assert_eq!(data.encryption_algorithm.algorithm, ID_PBES2, "{name}");
        let mut out = vec![0u8; store.store_data.raw().len()];
        assert_eq!(encode_to_slice(&data, &mut out).unwrap(), store.store_data.raw(), "{name}");
    }
}

/// What each sample's integrity check is.
#[test]
fn the_samples_integrity_checks() {
    for (name, kdf) in [
        ("legacyScryptKeyStore", ID_SCRYPT),
        ("kwpKeyStore", ID_PBKDF2),
        ("oldKeyStoreNoPW", ID_PBKDF2),
        ("oldKeyStore", ID_PBKDF2),
    ] {
        let der = sample(name);
        let store = ObjectStore::from_der(&der).unwrap();
        let ObjectStoreIntegrityCheck::Mac(check) = &store.integrity_check else {
            panic!("{name}: not a MAC")
        };
        assert_eq!(check.mac_algorithm.algorithm, ID_HMAC_WITH_SHA512, "{name}");
        assert_eq!(check.pbkd_algorithm.algorithm, kdf, "{name}");
        assert_eq!(check.mac.as_bytes().len(), 64, "{name}");
    }
    let der = sample("legacyScryptSignedKeyStore");
    let store = ObjectStore::from_der(&der).unwrap();
    let ObjectStoreIntegrityCheck::Signature(check) = &store.integrity_check else {
        panic!("not a signature")
    };
    // ecdsa-with-SHA512, with no parameters.
    assert_eq!(check.signature_algorithm.algorithm, oid!("1.2.840.10045.4.3.4"));
    assert_eq!(check.signature_algorithm.parameters, None);
    assert_eq!(check.certificates.as_ref().map(|c| c.len()), Some(1));
    assert_eq!(check.signature_value.unused_bits(), 0);
}

/// Trailing octets, a truncated store and one that is not DER are refused.
#[test]
fn what_is_not_a_der_store_is_refused() {
    let der = sample("oldKeyStore");
    let mut longer = der.clone();
    longer.push(0);
    assert!(ObjectStore::from_der(&longer).is_err());
    for len in [0, 1, 4, der.len() / 2, der.len() - 1] {
        assert!(ObjectStore::from_der(&der[..len]).is_err(), "{len}");
    }
    // The outer length in the long form with a leading zero octet: BER, not DER.
    let mut ber = vec![0x30, 0x83, 0x00];
    ber.extend_from_slice(&der[2..]);
    let refused = ObjectStore::from_der(&ber).unwrap_err();
    assert!(matches!(refused.kind(), ErrorKind::NonMinimalLength), "{refused:?}");
}

/// Store data of two elements is the encrypted form, and of any other number the plain
/// one, which one element is not.
#[test]
fn store_data_is_typed_by_its_element_count() {
    // SEQUENCE { SEQUENCE { INTEGER 1 }, [0] { SEQUENCE { SEQUENCE { OID 1.2 }, BIT STRING } } }
    let one = [
        0x30, 0x12, 0x30, 0x03, 0x02, 0x01, 0x01, 0xA0, 0x0B, 0x30, 0x09, 0x30, 0x03, 0x06, 0x01,
        0x2A, 0x03, 0x02, 0x00, 0x00,
    ];
    assert!(ObjectStore::from_der(&one).is_err());
}
