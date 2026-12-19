//! The implicit-rejection rows the FrodoKEM tests check decapsulation against, read from
//! bc-test-data's `pqc/crypto/frodo/rejection`, where each file's header says what made it.
//!
//! A table is read once and held to its full row count, so that a short file cannot pass for the
//! whole one; without bc-test-data the loader fails the test (see `test_data_loaders`).

use bouncycastle_core_test_framework::test_data_loaders::bc_test_data;
use std::sync::OnceLock;

const DIR: &str = "pqc/crypto/frodo/rejection";

/// The rows of `filename`, each split at its spaces; a `#` line is a comment.
fn rows(filename: &str, expected: usize) -> Vec<Vec<&'static str>> {
    // Leaked, so that the rows borrow for the life of the test binary as a table in the source
    // would.
    let contents: &'static str = bc_test_data(DIR, filename).leak();
    let rows: Vec<Vec<&str>> = contents
        .lines()
        .filter(|line| !line.starts_with('#') && !line.trim().is_empty())
        .map(|line| line.split(' ').collect())
        .collect();
    assert_eq!(rows.len(), expected, "{filename}: rows");
    rows
}

/// A row's fields, which must be `N`.
fn fields<const N: usize>(filename: &str, row: &[&'static str]) -> [&'static str; N] {
    row.try_into().unwrap_or_else(|_| panic!("{filename}: {} fields in {row:?}", row.len()))
}

fn dec(filename: &str, s: &str) -> usize {
    s.parse().unwrap_or_else(|_| panic!("{filename}: {s:?} is not a decimal number"))
}

/// A mask: exactly two hex digits.
fn mask(filename: &str, s: &str) -> u8 {
    assert_eq!(s.len(), 2, "{filename}: mask {s:?}");
    u8::from_str_radix(s, 16).unwrap_or_else(|_| panic!("{filename}: mask {s:?}"))
}

/// A shared secret: lower-case hex, as the tests compare it.
fn secret(filename: &str, s: &'static str) -> &'static str {
    assert!(
        !s.is_empty()
            && s.len().is_multiple_of(2)
            && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "{filename}: shared secret {s:?}"
    );
    s
}

/// The `place:value` pairs of a comma-separated list, `value` parsed by `value`.
fn pairs<T>(filename: &str, list: &str, value: impl Fn(&str) -> T) -> &'static [(usize, T)] {
    let pairs: Vec<(usize, T)> = list
        .split(',')
        .map(|pair| {
            let (place, v) =
                pair.split_once(':').unwrap_or_else(|| panic!("{filename}: pair {pair:?}"));
            (dec(filename, place), value(v))
        })
        .collect();
    pairs.leak()
}

/// `(file, count, offset of the tampered byte, mask XORed into it, shared secret bc-java returns)`.
pub type JavaRejection = (&'static str, usize, usize, u8, &'static str);

/// Rows of `bc-java-rejections.txt`: 12 for each salted set and 9 for each of the others.
const JAVA_REJECTIONS_LEN: usize = 4 * 12 + 4 * 9;

/// bc-java's secrets for ciphertexts with one byte changed: `bc-java-rejections.txt`.
pub fn java_rejections() -> &'static [JavaRejection] {
    static ROWS: OnceLock<Vec<JavaRejection>> = OnceLock::new();
    const FILE: &str = "bc-java-rejections.txt";
    ROWS.get_or_init(|| {
        let rows = rows(FILE, JAVA_REJECTIONS_LEN);
        rows.iter()
            .map(|row| {
                let [file, count, offset, m, ss] = fields(FILE, row);
                (file, dec(FILE, count), dec(FILE, offset), mask(FILE, m), secret(FILE, ss))
            })
            .collect()
    })
    .as_slice()
}

/// `(file, count, label, [(offset, mask), ...], shared secret)`.
pub type MultiRejection = (&'static str, usize, &'static str, &'static [(usize, u8)], &'static str);

/// Rows of `bc-java-multi-rejections.txt`: three cases of 9 labels for each salted set and of 8
/// for each of the others.
const JAVA_MULTI_REJECTIONS_LEN: usize = 4 * 27 + 4 * 24;

/// bc-java's secrets for ciphertexts changed in several places, or in one away from byte 0:
/// `bc-java-multi-rejections.txt`, whose header says what each label is.
pub fn java_multi_rejections() -> &'static [MultiRejection] {
    static ROWS: OnceLock<Vec<MultiRejection>> = OnceLock::new();
    const FILE: &str = "bc-java-multi-rejections.txt";
    ROWS.get_or_init(|| {
        let rows = rows(FILE, JAVA_MULTI_REJECTIONS_LEN);
        rows.iter()
            .map(|row| {
                let [file, count, label, places, ss] = fields(FILE, row);
                let places = pairs(FILE, places, |m| mask(FILE, m));
                (file, dec(FILE, count), label, places, secret(FILE, ss))
            })
            .collect()
    })
    .as_slice()
}

/// `(file, count, [(coefficient index, value), ...], shared secret)`.
pub type STRangeRow = (&'static str, usize, &'static [(usize, u16)], &'static str);

/// Rows of `bc-java-s-t-range.txt`: 12 for each set.
const JAVA_S_T_RANGE_LEN: usize = 8 * 12;

/// bc-java's secrets under private keys with S^T coefficients outside the sampling range, the
/// values written as 16-bit little-endian into the encoded S^T: `bc-java-s-t-range.txt`.
pub fn java_s_t_range() -> &'static [STRangeRow] {
    static ROWS: OnceLock<Vec<STRangeRow>> = OnceLock::new();
    const FILE: &str = "bc-java-s-t-range.txt";
    ROWS.get_or_init(|| {
        let rows = rows(FILE, JAVA_S_T_RANGE_LEN);
        rows.iter()
            .map(|row| {
                let [file, count, coeffs, ss] = fields(FILE, row);
                let coeffs = pairs(FILE, coeffs, |v| {
                    assert_eq!(v.len(), 4, "{FILE}: value {v:?}");
                    u16::from_str_radix(v, 16).unwrap_or_else(|_| panic!("{FILE}: value {v:?}"))
                });
                (file, dec(FILE, count), coeffs, secret(FILE, ss))
            })
            .collect()
    })
    .as_slice()
}

/// What a row of the reference witness changes in the file's case before decapsulating it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A row of `bc-java-rejections.txt`, repeated: one byte of the ciphertext.
    Java,
    /// The first or last byte of c1, c2 or the salt.
    Edge,
    /// One byte of c1, c2 or the salt, at an offset drawn from the seeded stream.
    Seeded,
    /// Nothing: the case's own ciphertext.
    Control,
    /// One byte of S^T in the private key, with the case's own ciphertext. A changed S^T
    /// byte rejects even this untampered ciphertext, so these rows witness rejection under
    /// a changed key.
    Key,
    /// The same byte of S^T as the `Key` row before it, and one byte of the ciphertext.
    KeyCt,
}

/// `(file, kind, count, private-key offset, mask XORed there, ciphertext offset, mask XORed
/// there, whether decapsulation accepted (took 𝑘′ at step 16), shared secret)`; offsets are
/// bytes of the whole private key and ciphertext.
pub type Row = (&'static str, Kind, usize, usize, u8, usize, u8, bool, &'static str);

/// Rows of `reference-witness.txt` per parameter set: 64 tampered ciphertexts, 3 controls, 8
/// changed keys with 2 ciphertexts.
pub const WITNESS_ROWS_PER_SET: usize = 64 + 3 + 2 * 8;

/// The FrodoKEM reference implementation's secrets, by its C and its Python:
/// `reference-witness.txt`, whose header says what the witnesses are and how the rows were chosen.
/// A key with a changed S^T can be held only by `pqc::frodokem`'s full private key, so the `Key`
/// and `KeyCt` rows are for the standard form alone.
pub fn reference_witness() -> &'static [Row] {
    static ROWS: OnceLock<Vec<Row>> = OnceLock::new();
    const FILE: &str = "reference-witness.txt";
    ROWS.get_or_init(|| {
        let rows = rows(FILE, 8 * WITNESS_ROWS_PER_SET);
        rows.iter()
            .map(|row| {
                let [file, kind, count, sk_offset, sk_mask, ct_offset, ct_mask, ss, accepted] =
                    fields(FILE, row);
                let kind = match kind {
                    "java" => Kind::Java,
                    "edge" => Kind::Edge,
                    "seeded" => Kind::Seeded,
                    "control" => Kind::Control,
                    "key" => Kind::Key,
                    "key-ct" => Kind::KeyCt,
                    _ => panic!("{FILE}: kind {kind:?}"),
                };
                let accepted = match accepted {
                    "1" => true,
                    "0" => false,
                    _ => panic!("{FILE}: accepted {accepted:?}"),
                };
                (
                    file,
                    kind,
                    dec(FILE, count),
                    dec(FILE, sk_offset),
                    mask(FILE, sk_mask),
                    dec(FILE, ct_offset),
                    mask(FILE, ct_mask),
                    accepted,
                    secret(FILE, ss),
                )
            })
            .collect()
    })
    .as_slice()
}
