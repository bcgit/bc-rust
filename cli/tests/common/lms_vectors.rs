//! The HSS and LMS vectors of RFC 8554, Appendix F and RFC 9858, Appendix A, from bc-test-data's
//! `pqc/crypto/lms`, for the tests of `bc-rust` and, by path, of `bc-rust-fips`.

use bouncycastle_core_test_framework::test_data_loaders::bc_test_data;

/// A public key, a message and its signature.
pub struct Vector {
    /// The file, for a failure's message.
    pub name: &'static str,
    pub pk: Vec<u8>,
    pub msg: Vec<u8>,
    pub sig: Vec<u8>,
}

/// The blocks of a vector file, which holds the RFC's text: a block starts at a line with a `!`,
/// and its bytes are the hex after each `$`, up to a `#` or the end of the line.
fn blocks(name: &str) -> Vec<Vec<u8>> {
    let mut blocks = Vec::new();
    for line in bc_test_data("pqc/crypto/lms", name).lines() {
        if line.starts_with('!') || blocks.is_empty() {
            blocks.push(Vec::new());
        }
        if let Some((_, after)) = line.split_once('$') {
            let hex = after.split('#').next().unwrap().trim();
            assert!(hex.len().is_multiple_of(2), "{name}: {hex}");
            let bytes = (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("valid hex"));
            blocks.last_mut().unwrap().extend(bytes);
        }
    }
    blocks
}

/// The HSS vectors: RFC 8554's two, of two levels over SHA-256, and RFC 9858's four, of one
/// level over each of the four hash functions of SP 800-208.
pub fn hss() -> Vec<Vector> {
    // The blocks each file holds, and which is the public key; the message and the signature
    // follow it. RFC 9858's files have the private key's SEED and I first.
    [
        ("testcase_1.txt", 3, 0),
        ("testcase_2.txt", 5, 0),
        ("rfc9858_testcase_1.txt", 5, 2),
        ("rfc9858_testcase_2.txt", 5, 2),
        ("rfc9858_testcase_3.txt", 5, 2),
        ("rfc9858_testcase_4.txt", 5, 2),
    ]
    .into_iter()
    .map(|(name, count, first)| {
        let blocks = blocks(name);
        assert_eq!(blocks.len(), count, "{name}: expected {count} blocks");
        let [pk, msg, sig] = blocks[first..first + 3].to_vec().try_into().unwrap();
        Vector { name, pk, msg, sig }
    })
    .collect()
}

/// The bare LMS vectors: the last level of RFC 8554's Test Case 2, which its file sets out again,
/// and RFC 9858's four without the number of levels (1) before the key and the number of signed
/// public keys (0) before the signature.
pub fn lms() -> Vec<Vector> {
    let mut vectors: Vec<Vector> = hss().split_off(1);
    let last_level = blocks("testcase_2.txt").split_off(3);
    [vectors[0].pk, vectors[0].sig] = last_level.try_into().unwrap();
    for vector in &mut vectors[1..] {
        assert_eq!(vector.pk.drain(..4).as_slice(), [0, 0, 0, 1], "{}", vector.name);
        assert_eq!(vector.sig.drain(..4).as_slice(), [0, 0, 0, 0], "{}", vector.name);
    }
    vectors
}
