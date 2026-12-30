//! The LMS and HSS public keys and the parameter tables behind them: the rows of the tables
//! against RFC 8554, RFC 9858 and SP 800-208, Section 4, the keys' encodings, and what a key
//! decoder refuses.

mod lms_common;

use bouncycastle_core::security_strength::SecurityStrength;
use bouncycastle_core::signature_key::SignatureFirstVerifyingKey;
use bouncycastle_core::traits::{Algorithm, AlgorithmInfo};
use bouncycastle_pqc::lms::{
    HSS, HSS_MAX_LEVELS, HSS_MAX_PK_LEN, HSS_MAX_SIG_LEN, HSSPublicKey, LMOTS_PARAMETER_SETS,
    LMOTSParameters, LMS, LMS_MAX_PK_LEN, LMS_MAX_SIG_LEN, LMS_PARAMETER_SETS, LMSHash,
    LMSParameters, LMSPublicKey,
};
use lms_common::{rfc8554_test_case_1, rfc9858_test_case};

use LMSHash::{SHA256, SHA256_192, SHAKE256_192, SHAKE256_256};

/// RFC 8554, Table 1 with the identifiers of its Table 4, and RFC 9858, Table 1: name, H, n,
/// w, p, id.
const LMOTS_ROWS: [(&str, LMSHash, usize, usize, usize, u32); 16] = [
    ("LMOTS_SHA256_N32_W1", SHA256, 32, 1, 265, 0x00000001),
    ("LMOTS_SHA256_N32_W2", SHA256, 32, 2, 133, 0x00000002),
    ("LMOTS_SHA256_N32_W4", SHA256, 32, 4, 67, 0x00000003),
    ("LMOTS_SHA256_N32_W8", SHA256, 32, 8, 34, 0x00000004),
    ("LMOTS_SHA256_N24_W1", SHA256_192, 24, 1, 200, 0x00000005),
    ("LMOTS_SHA256_N24_W2", SHA256_192, 24, 2, 101, 0x00000006),
    ("LMOTS_SHA256_N24_W4", SHA256_192, 24, 4, 51, 0x00000007),
    ("LMOTS_SHA256_N24_W8", SHA256_192, 24, 8, 26, 0x00000008),
    ("LMOTS_SHAKE_N32_W1", SHAKE256_256, 32, 1, 265, 0x00000009),
    ("LMOTS_SHAKE_N32_W2", SHAKE256_256, 32, 2, 133, 0x0000000A),
    ("LMOTS_SHAKE_N32_W4", SHAKE256_256, 32, 4, 67, 0x0000000B),
    ("LMOTS_SHAKE_N32_W8", SHAKE256_256, 32, 8, 34, 0x0000000C),
    ("LMOTS_SHAKE_N24_W1", SHAKE256_192, 24, 1, 200, 0x0000000D),
    ("LMOTS_SHAKE_N24_W2", SHAKE256_192, 24, 2, 101, 0x0000000E),
    ("LMOTS_SHAKE_N24_W4", SHAKE256_192, 24, 4, 51, 0x0000000F),
    ("LMOTS_SHAKE_N24_W8", SHAKE256_192, 24, 8, 26, 0x00000010),
];

/// RFC 8554, Table 2 with the identifiers of its Table 5, and RFC 9858, Table 2: name, H, m,
/// h, id.
const LMS_ROWS: [(&str, LMSHash, usize, usize, u32); 20] = [
    ("LMS_SHA256_M32_H5", SHA256, 32, 5, 0x00000005),
    ("LMS_SHA256_M32_H10", SHA256, 32, 10, 0x00000006),
    ("LMS_SHA256_M32_H15", SHA256, 32, 15, 0x00000007),
    ("LMS_SHA256_M32_H20", SHA256, 32, 20, 0x00000008),
    ("LMS_SHA256_M32_H25", SHA256, 32, 25, 0x00000009),
    ("LMS_SHA256_M24_H5", SHA256_192, 24, 5, 0x0000000A),
    ("LMS_SHA256_M24_H10", SHA256_192, 24, 10, 0x0000000B),
    ("LMS_SHA256_M24_H15", SHA256_192, 24, 15, 0x0000000C),
    ("LMS_SHA256_M24_H20", SHA256_192, 24, 20, 0x0000000D),
    ("LMS_SHA256_M24_H25", SHA256_192, 24, 25, 0x0000000E),
    ("LMS_SHAKE_M32_H5", SHAKE256_256, 32, 5, 0x0000000F),
    ("LMS_SHAKE_M32_H10", SHAKE256_256, 32, 10, 0x00000010),
    ("LMS_SHAKE_M32_H15", SHAKE256_256, 32, 15, 0x00000011),
    ("LMS_SHAKE_M32_H20", SHAKE256_256, 32, 20, 0x00000012),
    ("LMS_SHAKE_M32_H25", SHAKE256_256, 32, 25, 0x00000013),
    ("LMS_SHAKE_M24_H5", SHAKE256_192, 24, 5, 0x00000014),
    ("LMS_SHAKE_M24_H10", SHAKE256_192, 24, 10, 0x00000015),
    ("LMS_SHAKE_M24_H15", SHAKE256_192, 24, 15, 0x00000016),
    ("LMS_SHAKE_M24_H20", SHAKE256_192, 24, 20, 0x00000017),
    ("LMS_SHAKE_M24_H25", SHAKE256_192, 24, 25, 0x00000018),
];

/// An LMS public key of the two typecodes, with an I and a T[1] that count.
fn lms_key_bytes(lms_type: u32, lmots_type: u32, m: usize) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&lms_type.to_be_bytes());
    bytes.extend_from_slice(&lmots_type.to_be_bytes());
    bytes.extend((0..16 + m).map(|i| 0x10 + i as u8));
    bytes
}

fn hss_key_bytes(levels: u32, lms_type: u32, lmots_type: u32, m: usize) -> Vec<u8> {
    let mut bytes = levels.to_be_bytes().to_vec();
    bytes.extend_from_slice(&lms_key_bytes(lms_type, lmots_type, m));
    bytes
}

/// SP 800-208, Section 4 has four LM-OTS tables of four rows and four LMS tables of five.
#[test]
fn the_tables_are_sp_800_208_section_4s() {
    assert_eq!(LMOTS_PARAMETER_SETS.len(), 4 * 4);
    assert_eq!(LMS_PARAMETER_SETS.len(), 4 * 5);
    for (set, (name, hash, n, w, p, id)) in LMOTS_PARAMETER_SETS.iter().zip(LMOTS_ROWS) {
        assert_eq!(
            (set.name(), set.hash(), set.n(), set.w(), set.p(), set.typecode()),
            (name, hash, n, w, p, id)
        );
        assert_eq!(set.sig_len(), 4 + n * (p + 1), "{name}");
        assert_eq!(LMOTSParameters::from_typecode(id), Some(set), "{name}");
    }
    for (set, (name, hash, m, h, id)) in LMS_PARAMETER_SETS.iter().zip(LMS_ROWS) {
        assert_eq!(
            (set.name(), set.hash(), set.m(), set.h(), set.typecode()),
            (name, hash, m, h, id)
        );
        assert_eq!(set.pk_len(), 24 + m, "{name}");
        assert_eq!(LMSParameters::from_typecode(id), Some(set), "{name}");
    }
    // RFC 8554, Table 1, sig_len.
    let sig_lens: Vec<usize> = LMOTS_PARAMETER_SETS[..4].iter().map(|set| set.sig_len()).collect();
    assert_eq!(sig_lens, [8516, 4292, 2180, 1124]);
}

/// The reserved, unassigned and private-use identifiers of the two IANA registries name
/// nothing, and the registries are not one another's.
#[test]
fn a_typecode_outside_the_tables_names_no_set() {
    for typecode in [0, 0x11, 0x12, 0x18, 0x19, 0x100, 0x0100_0001, 0xDDDD_DDDD, u32::MAX] {
        assert_eq!(LMOTSParameters::from_typecode(typecode), None, "LM-OTS {typecode:#x}");
    }
    for typecode in [0, 1, 4, 0x19, 0x1A, 0x100, 0x0500_0000, 0xDDDD_DDDD, u32::MAX] {
        assert_eq!(LMSParameters::from_typecode(typecode), None, "LMS {typecode:#x}");
    }
    let known = (0..=0x40).filter(|&t| LMOTSParameters::from_typecode(t).is_some()).count();
    assert_eq!(known, 16);
    let known = (0..=0x40).filter(|&t| LMSParameters::from_typecode(t).is_some()).count();
    assert_eq!(known, 20);
}

#[test]
fn the_hash_functions() {
    for (hash, name, len, strength) in [
        (SHA256, "SHA-256", 32, SecurityStrength::_256bit),
        (SHA256_192, "SHA-256/192", 24, SecurityStrength::_192bit),
        (SHAKE256_256, "SHAKE256/256", 32, SecurityStrength::_256bit),
        (SHAKE256_192, "SHAKE256/192", 24, SecurityStrength::_192bit),
    ] {
        assert_eq!(
            (hash.name(), hash.output_len(), hash.security_strength()),
            (name, len, strength)
        );
    }
}

#[test]
fn the_lengths_and_names() {
    assert_eq!(HSS_MAX_LEVELS, 8);
    assert_eq!((LMS_MAX_PK_LEN, HSS_MAX_PK_LEN), (56, 60));
    // LMOTS_SHA256_N32_W1 with LMS_SHA256_M32_H25, and eight levels of it.
    assert_eq!(LMS_MAX_SIG_LEN, 12 + 32 * 266 + 32 * 25);
    assert_eq!(LMS_MAX_SIG_LEN, 9324);
    assert_eq!(HSS_MAX_SIG_LEN, 4 + 7 * (9324 + 56) + 9324);
    assert_eq!((LMS::ALG_NAME, HSS::ALG_NAME), ("LMS", "HSS"));
    assert_eq!(LMS::MAX_SECURITY_STRENGTH, SecurityStrength::_256bit);
    assert_eq!(HSS::MAX_SECURITY_STRENGTH, SecurityStrength::_256bit);
}

/// Every pairing SP 800-208, Section 4 allows, an LMS set with an LM-OTS set of its hash
/// function, makes a key that encodes as it was read; every other pairing is refused.
#[test]
fn a_key_is_of_one_hash_function() {
    let (mut accepted, mut refused) = (0, 0);
    for lms in &LMS_PARAMETER_SETS {
        for lmots in &LMOTS_PARAMETER_SETS {
            let lms_bytes = lms_key_bytes(lms.typecode(), lmots.typecode(), lms.m());
            let hss_bytes = hss_key_bytes(3, lms.typecode(), lmots.typecode(), lms.m());
            if lms.hash() != lmots.hash() {
                assert!(LMSPublicKey::from_bytes(&lms_bytes).is_err(), "{lms:?} {lmots:?}");
                assert!(HSSPublicKey::from_bytes(&hss_bytes).is_err(), "{lms:?} {lmots:?}");
                refused += 1;
                continue;
            }
            let key = LMSPublicKey::from_bytes(&lms_bytes).unwrap();
            assert_eq!((key.lms_parameters(), key.lmots_parameters()), (lms, lmots));
            assert_eq!(key.hash(), lms.hash());
            assert_eq!(key.encoded_len(), 24 + lms.m());
            assert_eq!(key.sig_len(), 12 + lmots.n() * (lmots.p() + 1) + lms.m() * lms.h());
            assert!(key.sig_len() <= LMS_MAX_SIG_LEN);
            let mut out = [0xA5u8; LMS_MAX_PK_LEN];
            let len = key.encode_out(&mut out);
            assert_eq!(&out[..len], lms_bytes);
            assert!(out[len..].iter().all(|b| *b == 0), "what follows the encoding is cleared");

            let hss = HSSPublicKey::from_bytes(&hss_bytes).unwrap();
            assert_eq!((hss.levels(), hss.lms_public_key(), hss.hash()), (3, &key, lms.hash()));
            assert_eq!(hss.encoded_len(), 28 + lms.m());
            let mut out = [0xA5u8; HSS_MAX_PK_LEN];
            let len = hss.encode_out(&mut out);
            assert_eq!(&out[..len], hss_bytes);
            assert!(out[len..].iter().all(|b| *b == 0), "what follows the encoding is cleared");
            accepted += 1;
        }
    }
    assert_eq!((accepted, refused), (4 * 5 * 4, 20 * 16 - 80));
}

/// RFC 9858, Table 3, and RFC 8554, Table 3 as its verified erratum 7409 has the two-level
/// rows: the HSS signature sizes of some parameter sets.
#[test]
fn signature_sizes_of_the_rfcs() {
    let sig_len = |lms_type, lmots_type, m| {
        LMSPublicKey::from_bytes(&lms_key_bytes(lms_type, lmots_type, m)).unwrap().sig_len()
    };
    // ParmSet 15 and 20, one level: 256-bit and 192-bit hash, W4 and W8.
    assert_eq!(4 + sig_len(7, 3, 32), 2672);
    assert_eq!(4 + sig_len(7, 4, 32), 1616);
    assert_eq!(4 + sig_len(8, 3, 32), 2832);
    assert_eq!(4 + sig_len(8, 4, 32), 1776);
    assert_eq!(4 + sig_len(0xC, 7, 24), 1624);
    assert_eq!(4 + sig_len(0xC, 8, 24), 1024);
    assert_eq!(4 + sig_len(0xD, 7, 24), 1744);
    assert_eq!(4 + sig_len(0xD, 8, 24), 1144);
    // ParmSet 15/10, 20/15 and 25/15, two levels, W8: a signature, a public key, a signature.
    assert_eq!(4 + sig_len(7, 4, 32) + 56 + sig_len(6, 4, 32), 3124);
    assert_eq!(4 + sig_len(8, 4, 32) + 56 + sig_len(7, 4, 32), 3444);
    assert_eq!(4 + sig_len(9, 4, 32) + 56 + sig_len(7, 4, 32), 3604);
    assert_eq!(4 + sig_len(0xC, 8, 24) + 48 + sig_len(0xB, 8, 24), 1972);
}

/// RFC 8554, Section 6: "The number of levels is denoted as L and is between one and eight,
/// inclusive."
#[test]
fn hss_levels_are_one_to_eight() {
    for levels in 1..=8 {
        let key = HSSPublicKey::from_bytes(&hss_key_bytes(levels, 5, 4, 32)).unwrap();
        assert_eq!(key.levels(), levels);
    }
    for levels in [0, 9, 10, 0x100, 0x0100_0000, 0x0100_0001, 0x8000_0001, u32::MAX] {
        assert!(HSSPublicKey::from_bytes(&hss_key_bytes(levels, 5, 4, 32)).is_err(), "L {levels}");
    }
}

/// A key of any length but its own is refused, an LMS key is not an HSS key, and an HSS key is
/// not an LMS key.
#[test]
fn a_key_of_another_length_is_refused() {
    for (lms_type, lmots_type, m) in [(5, 4, 32), (0xA, 8, 24), (0x13, 9, 32), (0x18, 0xD, 24)] {
        let lms_bytes = lms_key_bytes(lms_type, lmots_type, m);
        let hss_bytes = hss_key_bytes(1, lms_type, lmots_type, m);
        LMSPublicKey::from_bytes(&lms_bytes).unwrap();
        HSSPublicKey::from_bytes(&hss_bytes).unwrap();
        for len in 0..lms_bytes.len() {
            assert!(LMSPublicKey::from_bytes(&lms_bytes[..len]).is_err(), "{len} bytes");
        }
        for len in 0..hss_bytes.len() {
            assert!(HSSPublicKey::from_bytes(&hss_bytes[..len]).is_err(), "{len} bytes");
        }
        for extra in [1, 4, 8, 16] {
            let mut longer = lms_bytes.clone();
            longer.resize(lms_bytes.len() + extra, 0);
            assert!(LMSPublicKey::from_bytes(&longer).is_err(), "{extra} more");
            let mut longer = hss_bytes.clone();
            longer.resize(hss_bytes.len() + extra, 0);
            assert!(HSSPublicKey::from_bytes(&longer).is_err(), "{extra} more");
        }
        assert!(LMSPublicKey::from_bytes(&hss_bytes).is_err());
        assert!(HSSPublicKey::from_bytes(&lms_bytes).is_err());
    }
    // The keys of the RFCs' test cases, each given to the other decoder.
    let hss_bytes = rfc8554_test_case_1().pk;
    assert!(LMSPublicKey::from_bytes(&hss_bytes).is_err());
    assert!(HSSPublicKey::from_bytes(&hss_bytes[4..]).is_err());
    LMSPublicKey::from_bytes(&hss_bytes[4..]).unwrap();
}

/// A typecode that is not a parameter set of SP 800-208 is refused in a key.
#[test]
fn a_key_of_an_unknown_parameter_set_is_refused() {
    for lms_type in [0, 4, 0x19, 0xDDDD_DDDD, u32::MAX] {
        for m in [24, 32] {
            assert!(LMSPublicKey::from_bytes(&lms_key_bytes(lms_type, 4, m)).is_err());
            assert!(HSSPublicKey::from_bytes(&hss_key_bytes(1, lms_type, 4, m)).is_err());
        }
    }
    for lmots_type in [0, 0x11, 0xDDDD_DDDD, u32::MAX] {
        assert!(LMSPublicKey::from_bytes(&lms_key_bytes(5, lmots_type, 32)).is_err());
        assert!(HSSPublicKey::from_bytes(&hss_key_bytes(1, 5, lmots_type, 32)).is_err());
    }
}

/// Two keys are equal when every field is, and a copy is equal to its original.
#[test]
fn equality_and_copies() {
    let bytes = hss_key_bytes(2, 5, 4, 32);
    let key = HSSPublicKey::from_bytes(&bytes).unwrap();
    assert_eq!(key.clone(), key);
    assert_eq!(key.lms_public_key().clone(), *key.lms_public_key());
    // L, the LMS set (H5 to H10), the LM-OTS set (W8 to W4), I, and the first and last bytes
    // of T[1].
    for (at, change) in [(3, 1), (7, 3), (11, 7), (12, 1), (27, 0x80), (28, 1), (59, 1)] {
        let mut other = bytes.clone();
        other[at] ^= change;
        let other = HSSPublicKey::from_bytes(&other).unwrap();
        assert_ne!(other, key, "byte {at}");
        if at >= 4 {
            assert_ne!(other.lms_public_key(), key.lms_public_key(), "byte {at}");
        }
    }
}

/// `Debug` and `Display` name the type and the parameter sets and show the fold of T[1] that
/// the crate's other public keys show of theirs.
#[test]
fn debug_and_display() {
    let pk = HSSPublicKey::from_bytes(&rfc8554_test_case_1().pk).unwrap();
    let shown = format!("{pk:?}");
    assert_eq!(format!("{pk}"), shown);
    let (kind, id) = shown.split_once('(').unwrap();
    assert_eq!(kind, "HSSPublicKey<L=2, LMS_SHA256_M32_H5, LMOTS_SHA256_N32_W8>");
    let id = id.strip_suffix(')').unwrap();
    assert_eq!(id.len(), 40);
    assert!(id.bytes().all(|b| b.is_ascii_hexdigit()));

    let lms = pk.lms_public_key();
    let lms_shown = format!("{lms:?}");
    assert_eq!(format!("{lms}"), lms_shown);
    assert_eq!(lms_shown, format!("LMSPublicKey<LMS_SHA256_M32_H5, LMOTS_SHA256_N32_W8>({id})"));

    // The identifier is the key's: another T[1] shows another.
    let mut other = rfc8554_test_case_1().pk;
    other[59] ^= 1;
    let other = format!("{:?}", HSSPublicKey::from_bytes(&other).unwrap());
    assert_ne!(other, shown);
    // A 24-byte root folds to 20 bytes as well.
    let short = HSSPublicKey::from_bytes(&rfc9858_test_case(1).pk).unwrap();
    let short = format!("{short}");
    assert!(short.starts_with("HSSPublicKey<L=1, LMS_SHA256_M24_H5, LMOTS_SHA256_N24_W8>("));
    assert_eq!(short.split_once('(').unwrap().1.len(), 41);
}

/// A worker says which algorithm it is of and reports the strength of its key's hash.
#[test]
fn a_verifier_names_its_algorithm_and_strength() {
    for (number, strength) in [(1, SecurityStrength::_192bit), (3, SecurityStrength::_256bit)] {
        let vector = rfc9858_test_case(number);
        let hss = HSSPublicKey::from_bytes(&vector.pk).unwrap();
        let verifier = hss.create_verifier_for(&vector.sig, ()).unwrap();
        assert_eq!((verifier.alg_name(), verifier.max_security_strength()), ("HSS", strength));
        let lms = hss.lms_public_key();
        let verifier = lms.create_verifier_for(&vector.sig[4..], ()).unwrap();
        assert_eq!((verifier.alg_name(), verifier.max_security_strength()), ("LMS", strength));
    }
}
