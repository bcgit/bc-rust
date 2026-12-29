//! The labelled KDF's buffer contracts. Its values are pinned by the DHKEM and HPKE vector
//! suites; these are the rules a direct caller meets.

use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_ec::dhkem::hazmat::{MAX_NH, labeled_expand, labeled_extract_out};

/// `labeled_extract_out` writes Nh bytes and leaves the rest of a stale buffer zero.
#[test]
fn labeled_extract_out_clears_the_buffer_past_the_prk() {
    let mut out = [0xFFu8; MAX_NH];
    let nh =
        labeled_extract_out::<SHA256>(b"KEM\x00\x20", &[], b"label", &[b"ikm"], &mut out).unwrap();
    assert_eq!(nh, 32);
    assert_ne!(out[..32], [0xFFu8; 32]);
    assert_eq!(out[32..], [0u8; 32]);
    // The input keying material is the concatenation of its parts.
    let mut joined = [0xFFu8; MAX_NH];
    labeled_extract_out::<SHA256>(b"KEM\x00\x20", &[], b"label", &[b"ik", b"m"], &mut joined)
        .unwrap();
    assert_eq!(out, joined);
}

fn prk() -> KeyMaterial<MAX_NH> {
    KeyMaterial::<MAX_NH>::from_bytes_as_type(&[0x5A; 32], KeyType::MACKey).unwrap()
}

/// The longest output HKDF-SHA256 gives, 255 blocks, is produced.
#[test]
fn labeled_expand_takes_255_blocks() {
    let mut out = vec![0u8; 255 * 32];
    let written =
        labeled_expand::<SHA256>(b"KEM\x00\x20", &prk(), b"label", &[], &mut out).unwrap();
    assert_eq!(written, 255 * 32);
    assert_ne!(out[..32], out[32..64]);
    // A partial last block is counted as what was written.
    let mut short = [0u8; 33];
    assert_eq!(labeled_expand::<SHA256>(b"KEM\x00\x20", &prk(), b"label", &[], &mut short), Ok(33));
    assert_ne!(out[254 * 32..], [0u8; 32]);
}

/// One byte more would wrap the block counter, so it is a panic and not a wrong answer.
#[test]
#[should_panic(expected = "L is too long")]
fn labeled_expand_refuses_more_than_255_blocks() {
    let mut out = vec![0u8; 255 * 32 + 1];
    labeled_expand::<SHA256>(b"KEM\x00\x20", &prk(), b"label", &[], &mut out).unwrap();
}

/// Nothing to write is nothing written, where HKDF-Expand itself refuses a length of zero.
#[test]
fn labeled_expand_of_no_bytes_writes_none() {
    assert_eq!(labeled_expand::<SHA256>(b"KEM\x00\x20", &prk(), b"label", &[], &mut []), Ok(0));
}

/// The info is in at most four parts.
#[test]
#[should_panic(expected = "too many parts")]
fn labeled_expand_refuses_a_fifth_part_of_info() {
    let parts: [&[u8]; 5] = [b"a", b"b", b"c", b"d", b"e"];
    labeled_expand::<SHA256>(b"KEM\x00\x20", &prk(), b"label", &parts, &mut [0u8; 32]).unwrap();
}

/// Four parts are the info they are the concatenation of.
#[test]
fn labeled_expand_takes_its_info_in_four_parts() {
    let (mut joined, mut parted) = ([0u8; 48], [0u8; 48]);
    labeled_expand::<SHA256>(b"KEM\x00\x20", &prk(), b"label", &[b"abcd"], &mut joined).unwrap();
    let parts: [&[u8]; 4] = [b"a", b"b", b"c", b"d"];
    labeled_expand::<SHA256>(b"KEM\x00\x20", &prk(), b"label", &parts, &mut parted).unwrap();
    assert_eq!(joined, parted);
}

/// A PRK shorter than the hash's output is not one.
#[test]
#[should_panic(expected = "a PRK of Nh bytes")]
fn labeled_expand_refuses_a_short_prk() {
    let short = KeyMaterial::<MAX_NH>::from_bytes_as_type(&[0x5A; 31], KeyType::MACKey).unwrap();
    labeled_expand::<SHA256>(b"KEM\x00\x20", &short, b"label", &[], &mut [0u8; 32]).unwrap();
}

/// A salt changes the PRK, an all-zero one is the empty one (HMAC pads its key with zeros),
/// and the PRK claims nothing of the salt's strength.
#[test]
fn labeled_extract_takes_a_salt_and_types_the_prk_unknown() {
    use bouncycastle_core::key_material::KeyMaterialTrait;
    use bouncycastle_core::security_strength::SecurityStrength;
    use bouncycastle_ec::dhkem::hazmat::labeled_extract_prk_into;

    let extract = |salt: &[u8]| {
        let mut prk = KeyMaterial::<MAX_NH>::new();
        labeled_extract_prk_into::<SHA256>(b"KEM\x00\x20", salt, b"label", &[b"ikm"], &mut prk)
            .unwrap();
        assert_eq!(prk.key_type(), KeyType::Unknown);
        assert_eq!(prk.security_strength(), SecurityStrength::None);
        prk.ref_to_bytes().to_vec()
    };
    let none = extract(&[]);
    assert_eq!(none.len(), 32);
    assert_eq!(extract(&[0u8; 32]), none);
    assert_ne!(extract(&[0x5A; 32]), none);
    assert_ne!(extract(&[0x5A; MAX_NH]), extract(&[0x5A; 32]));
}

/// A salt is at most the longest hash output.
#[test]
#[should_panic(expected = "a salt of at most MAX_NH bytes")]
fn labeled_extract_refuses_a_salt_longer_than_max_nh() {
    let mut out = [0u8; MAX_NH];
    labeled_extract_out::<SHA256>(b"KEM\x00\x20", &[0x5A; MAX_NH + 1], b"label", &[], &mut out)
        .unwrap();
}
