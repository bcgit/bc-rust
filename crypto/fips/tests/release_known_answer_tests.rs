//! That the optimiser has not evaluated a known-answer test when a program was compiled, checked
//! on the program itself: `tests/consumers/known-answers`, built in release with LTO. Every
//! vector in the sources of the self-tests must be in the binary, and the self-test must fail
//! once a bit of it is changed there: a self-test that had become `true`, or whose answers had
//! been computed ahead of time, would pass as before. What makes the vectors opaque, and why
//! this is tested as well, is in `bouncycastle_core::fips`, "Known answers the compiler cannot
//! evaluate".
//!
//! The program is built without the software integrity test, which would refuse the changed
//! file before any of the other self-tests ran.
//!
//! The vectors are read from the sources, so that one added to a self-test is tested without
//! being listed here: every byte array a known-answer constant holds, written as a list of
//! bytes, as a repeated byte (`[0x0b; 20]`) or as a byte string, an input as much as an expected
//! answer. A constant written another way stops the test, each file has its count of vectors
//! in [`SOURCES`], and every `0x` of a file must be in a vector read from it or flip a bit
//! ([`vectors_in`]), so none is passed over unseen. One of [`SHORTEST`] bytes or more is
//! looked for in the program's read-only data by its bytes. A shorter one may be there by chance,
//! so it is looked for beside the longer ones of its constant.

#![cfg(target_os = "linux")]

use std::collections::{BTreeSet, HashMap};
use std::fs::{self, File};
use std::ops::Range;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use bouncycastle_fips::{SELF_TESTED, SelfTestError, SelfTestedAlgorithm};

#[path = "common/nested_workspace.rs"]
mod nested_workspace;

const PACKAGE: &str = "fips-consumer-known-answers";

/// The shortest vector looked for in the binary by its bytes alone.
const SHORTEST: usize = 8;

/// The constants that hold no known answer: the message a pair-wise consistency test signs,
/// which has no expected signature.
const NOT_KNOWN_ANSWERS: &[&str] = &["PCT_MESSAGE"];

/// A file of known answers, from the `crypto` directory.
struct Source {
    file: &'static str,
    /// The algorithms whose self-tests read it.
    algorithms: &'static [SelfTestedAlgorithm],
    /// How many vectors it holds, the empty ones aside.
    count: usize,
    /// The fields that hold an expected answer, by the last part of their name. The others are
    /// inputs.
    answers: &'static [&'static str],
    /// The constant, or the field, of a signature that must be refused, if the file has one.
    /// With a bit of one of its vectors changed the signature is still refused, so the
    /// self-test may pass.
    refused: Option<&'static str>,
    /// The files of the self-tests that read it, where it has none of its own.
    read_in: &'static [&'static str],
}

const fn source(
    file: &'static str,
    algorithms: &'static [SelfTestedAlgorithm],
    count: usize,
    answers: &'static [&'static str],
) -> Source {
    Source { file, algorithms, count, answers, refused: None, read_in: &[] }
}

impl Source {
    const fn refused(self, refused: &'static str) -> Self {
        Self { refused: Some(refused), ..self }
    }

    const fn read_in(self, read_in: &'static [&'static str]) -> Self {
        Self { read_in, ..self }
    }
}

/// Every file of known answers, in the order the self-tests run.
const SOURCES: &[Source] = {
    use SelfTestedAlgorithm::*;
    &[
        source("digest/src/sha1/self_test.rs", &[SHA1], 2, &["md"]),
        source("digest/src/sha2/self_test.rs", &[SHA256, SHA512], 4, &["md"]),
        source("digest/src/hmac/self_test.rs", &[HMAC], 3, &["mac"]),
        source("digest/src/sha3/self_test.rs", &[SHA3], 4, &["sha3_256_md", "shake128_md"]),
        source(
            "symmetric/src/aes/self_test.rs",
            &[AES],
            52,
            &["gcm_ct", "gcm_tag", "cbc_ct", "ct", "tag", "out"],
        ),
        source("symmetric/src/tdes/self_test.rs", &[TDES], 14, &["ct", "tag"]),
        source(
            "symmetric/src/ascon/self_test.rs",
            &[AsconHash, AsconAEAD],
            11,
            &["hash256_md", "cxof128_md", "ct", "tag"],
        ),
        source("digest/src/hkdf/self_test.rs", &[HKDF], 4, &["okm"]),
        source("digest/src/concatkdf/self_test.rs", &[ConcatKDF], 3, &["dkm"]),
        source("digest/src/x963kdf/self_test.rs", &[X963KDF], 3, &["key_data"]),
        source("digest/src/pbkdf2/self_test.rs", &[PBKDF2], 3, &["mk"]),
        source("symmetric/src/kbkdf/self_test.rs", &[KBKDF], 3, &["k_out"]),
        source("rng/src/hash_drbg_self_test.rs", &[Hash_DRBG], 16, &["returned"]),
        source("rng/src/hmac_drbg_self_test.rs", &[HMAC_DRBG], 16, &["returned"]),
        source("rng/src/ctr_drbg_self_test.rs", &[CTR_DRBG], 30, &["returned"]),
        source("ec/src/ecdsa/self_test.rs", &[ECDSA], 15, &["sig"]).refused("SIGVER_REJECT"),
        source("ec/src/ed/ed25519/self_test.rs", &[Ed25519], 9, &["sig"]).refused("SIGVER_REJECT"),
        source("ec/src/ed/ed448/self_test.rs", &[Ed448], 10, &["sig"]).refused("SIGVER_REJECT"),
        source("ec/src/eccdh/self_test.rs", &[ECC_CDH], 4, &["z"]),
        source("modexp/src/rsa/self_test.rs", &[RSA], 16, &["sig"]).refused("SIGVER_REJECT"),
        source("pqc/src/slhdsa/self_test.rs", &[SLHDSA], 14, &["keygen_sk", "sig_sha256"]),
        source("pqc/src/lms/self_test.rs", &[LMS], 8, &["root"]),
        source(
            "pqc/src/mlkem_common/self_test_kat.rs",
            &[MLKEM, MLKEMLowMemory],
            15,
            &[
                "keygen_dk", "encaps_c", "encaps_k", "decaps_k", "reject_k", "seed_encaps_c",
                "seed_encaps_k", "seed_reject_k",
            ],
        )
        .read_in(&["pqc/src/mlkem/self_test.rs", "pqc/src/mlkem_lowmemory/self_test.rs"]),
        source(
            "pqc/src/mldsa_common/self_test_kat.rs",
            &[MLDSA, MLDSALowMemory],
            6,
            &["sk", "pk", "sig"],
        )
        .refused("sig_z_out_of_range")
        .read_in(&["pqc/src/mldsa/self_test.rs", "pqc/src/mldsa_lowmemory/self_test.rs"]),
    ]
};

/// A byte array written out in a known-answer constant.
#[derive(Clone, Debug)]
struct Vector {
    /// The constant it is in.
    record: String,
    /// The field it initialises, through the fields that one is in, or the constant's name if it
    /// is the whole of it.
    field: String,
    bytes: Vec<u8>,
    /// How many `0x` it is written with.
    written: usize,
}

impl Vector {
    fn is_short(&self) -> bool {
        self.bytes.len() < SHORTEST
    }

    /// Whether it is `name`, or in it.
    fn is_in(&self, name: &str) -> bool {
        self.record == name || self.field.split('.').any(|part| part == name)
    }
}

/// `code` without its `//` comments, a line at a time. No known-answer file has `//` in a
/// literal.
fn without_comments(code: &str) -> String {
    code.lines().map(|line| line.split("//").next().unwrap()).collect::<Vec<_>>().join("\n")
}

/// The end of the bracketed group that opens at `open`: the index of its closing bracket.
fn closing(text: &str, open: usize) -> usize {
    let bytes = text.as_bytes();
    let mut depth = 0usize;
    let mut at = open;
    while at < bytes.len() {
        match bytes[at] {
            b'"' => at += 1 + text[at + 1..].find('"').expect("a string ends"),
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth -= 1;
                if depth == 0 {
                    return at;
                }
            }
            _ => {}
        }
        at += 1;
    }
    panic!("an unclosed bracket in {text}");
}

/// The bytes of an array or byte string literal: `[0x.., 0x..]`, `[0x..; n]`, `b".."` or
/// `*b".."`. `None` if `value` is not one of these.
fn bytes_of(value: &str) -> Option<Vec<u8>> {
    let byte = |e: &str| {
        let e = e.trim();
        u8::from_str_radix(e.strip_suffix("u8").unwrap_or(e).strip_prefix("0x")?, 16).ok()
    };
    let value = value.trim();
    if let Some(string) = value.trim_start_matches('*').strip_prefix("b\"") {
        let string = string.strip_suffix('"')?;
        // No escape is read: a string with one is not a literal this reads.
        return (!string.contains(['\\', '"'])).then(|| string.as_bytes().to_vec());
    }
    let inner = value.strip_prefix('[')?.strip_suffix(']')?;
    if let Some((element, count)) = inner.split_once(';') {
        return Some(vec![byte(element)?; count.trim().parse().ok()?]);
    }
    inner.split(',').map(str::trim).filter(|e| !e.is_empty()).map(byte).collect()
}

/// The top-level, comma-separated parts of `text`.
fn parts(text: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let (mut start, mut at) = (0, 0);
    while at < text.len() {
        match text.as_bytes()[at] {
            b'(' | b'[' | b'{' => at = closing(text, at),
            b'"' => at += 1 + text[at + 1..].find('"').expect("a string ends"),
            b',' => {
                parts.push(&text[start..at]);
                start = at + 1;
            }
            _ => {}
        }
        at += 1;
    }
    parts.push(&text[start..]);
    parts.into_iter().map(str::trim).filter(|part| !part.is_empty()).collect()
}

/// Reads the value of `field` of the constant `record` of `file` into `vectors`.
///
/// # Panics
/// If the value is none of: a literal [`bytes_of`] reads, a struct literal of such values, a
/// number, or the name of another constant.
fn read_value(file: &str, record: &str, field: &str, value: &str, vectors: &mut Vec<Vector>) {
    let value = value.trim();
    let is_name =
        |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    // The name of a struct, with its generic arguments if it is written with them.
    let is_struct_name = |s: &str| match s.split_once("::<") {
        Some((name, arguments)) => is_name(name) && arguments.ends_with('>'),
        None => is_name(s),
    };
    if let Some(bytes) = bytes_of(value) {
        let written = value.matches("0x").count();
        vectors.push(Vector { record: record.into(), field: field.into(), bytes, written });
    } else if let Some(open) = value.find('{').filter(|_| value.ends_with('}')) {
        // A struct literal: `Name { field: value, .. }`.
        assert!(
            is_struct_name(value[..open].trim()),
            "{file}: {record}: {field} is not read: {value}"
        );
        for part in parts(&value[open + 1..value.len() - 1]) {
            let (name, value) = part
                .split_once(':')
                .unwrap_or_else(|| panic!("{file}: {record}: not read: {part}"));
            assert!(is_name(name.trim()), "{file}: {record}: not read: {part}");
            let name = match field == record {
                true => name.trim().to_string(),
                false => format!("{field}.{}", name.trim()),
            };
            read_value(file, record, &name, value, vectors);
        }
    } else {
        // A number, or another constant, which is read where it is written.
        assert!(value.split("::").all(is_name), "{file}: {record}: {field} is not read: {value}");
    }
}

/// The constant the line `line` begins with, whatever its visibility and the attributes ahead
/// of it on the line: its name, its type and its value, which may go on over further lines.
/// `None` if the line begins with something else: a function, a `const` parameter of a generic
/// type, which ends with a `,` or a `>` and not with a `;`, or a constant with no value.
///
/// # Panics
/// If what begins as a constant has an array in its type, or an array, a struct or a byte
/// string in its value, and no end that is read.
fn constant_at<'a>(file: &str, line: &'a str) -> Option<(&'a str, &'a str, &'a str)> {
    let blank = [' ', '\t'];
    let mut item = line.trim_start_matches(blank);
    while item.starts_with("#[") {
        item = item[closing(item, 1) + 1..].trim_start_matches(blank);
    }
    if let Some(after) = item.strip_prefix("pub").filter(|a| a.starts_with(['(', ' '])) {
        let after = after.trim_start_matches(blank);
        item = match after.starts_with('(') {
            true => after[closing(after, 0) + 1..].trim_start_matches(blank),
            false => after,
        };
    }
    let item = ["const ", "static "].iter().find_map(|k| item.strip_prefix(k))?;
    let item = item.strip_prefix("mut ").unwrap_or(item);
    let (name, after) = item.split_once(':')?;
    let name = name.trim();
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }

    // The type, to the `=` after it. `<` and `>` are brackets in a type.
    let bytes = after.as_bytes();
    let (mut at, mut angles) = (0, 0usize);
    let kind = loop {
        match bytes.get(at) {
            Some(b'(' | b'[' | b'{') => at = closing(after, at),
            Some(b'<') => angles += 1,
            Some(b'>') if angles > 0 => angles -= 1,
            Some(b'=') if angles == 0 => break &after[..at],
            Some(b';') if angles == 0 && !after[..at].contains('[') => return None,
            Some(b',' | b'>' | b')' | b']' | b'}') | None if angles == 0 => {
                assert!(!after[..at].contains('['), "{file}: {name} is not read: no value");
                return None;
            }
            Some(b';') | None => panic!("{file}: {name} is not read: no value"),
            _ => {}
        }
        at += 1;
    };

    // The value, to the `;` after it. `<` and `>` are brackets after `::` alone.
    let value = &after[kind.len() + 1..];
    let bytes = value.as_bytes();
    let (mut at, mut angles) = (0, 0usize);
    loop {
        let ends = match bytes.get(at) {
            Some(b'(' | b'[' | b'{') => {
                at = closing(value, at);
                false
            }
            Some(b'"') => match value[at + 1..].find('"') {
                Some(len) => {
                    at += 1 + len;
                    false
                }
                None => true,
            },
            Some(b'<') if value[..at].ends_with("::") => {
                angles += 1;
                false
            }
            Some(b'>') if angles > 0 => {
                angles -= 1;
                false
            }
            Some(b',') if angles > 0 => false,
            Some(b';') => return Some((name, kind.trim(), value[..at].trim())),
            Some(b',' | b'>' | b')' | b']' | b'}') | None => true,
            _ => false,
        };
        if ends {
            let holds_bytes = kind.contains('[') || value[..at].contains(['[', '{', '"']);
            assert!(!holds_bytes, "{file}: {name} is not read: its value has no end");
            return None;
        }
        at += 1;
    }
}

/// The byte arrays written out in the constants of `source`, the text of `file`, ahead of its
/// unit tests, in the order they are written.
///
/// # Panics
/// If a constant with an array in its type, or an array, a struct or a byte string in its
/// value, holds anything [`read_value`] cannot read, so that no vector is passed over for the
/// form it is written in. If a `0x` is written anywhere else than in a vector read here, for
/// the form of a constant that this does not know as one. The others allowed are those that do
/// not write a vector out: the mask of a bit that is flipped (`^= 0x01`), and the one byte a
/// local array is filled with (`let mut encoded = [0x04u8; 65];`).
fn vectors_in(file: &str, source: &str) -> Vec<Vector> {
    let code = without_comments(source.split("mod tests {").next().unwrap());
    let mut vectors = Vec::new();
    // The `0x` of the vectors of [`NOT_KNOWN_ANSWERS`].
    let mut set_aside = 0;
    let mut rest = code.as_str();
    while !rest.is_empty() {
        let line_len = rest.find('\n').map_or(rest.len(), |n| n + 1);
        let constant = constant_at(file, rest);
        rest = &rest[line_len..];
        let Some((name, kind, value)) = constant else { continue };
        // A constant with no array in its type, and no array, struct or byte string in its
        // value, is a length, a status or a name.
        if kind.ends_with("str") || !(kind.contains('[') || value.contains(['[', '{', '"'])) {
            continue;
        }
        // The copy a fault-induction build corrupts is made from the constant it copies.
        if value.trim_start_matches('&').starts_with('{') {
            assert!(name.contains("SELF_TEST_KAT"), "{file}: {name}: {value}");
            continue;
        }
        if NOT_KNOWN_ANSWERS.contains(&name) {
            let mut aside = Vec::new();
            read_value(file, name, name, value, &mut aside);
            set_aside += aside.iter().map(|v| v.written).sum::<usize>();
        } else {
            read_value(file, name, name, value, &mut vectors);
        }
    }

    let read = set_aside + vectors.iter().map(|v| v.written).sum::<usize>();
    let elsewhere: usize = code
        .lines()
        .map(|line| {
            let filled = line.trim().strip_prefix("let ").and_then(|l| l.split_once('='));
            match filled.and_then(|(_, value)| value.trim().strip_suffix(';')) {
                Some(value) if value.contains(';') && bytes_of(value).is_some() => 1,
                _ => line.matches("^= 0x").count(),
            }
        })
        .sum();
    assert_eq!(
        read + elsewhere,
        code.matches("0x").count(),
        "{file}: the `0x` read in its vectors and allowed outside them ({elsewhere}), against \
         those written: a vector is written in a form that is not read"
    );
    vectors
}

impl Source {
    fn text(file: &str) -> String {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join(file);
        fs::read_to_string(path).unwrap()
    }

    /// Its vectors, in the order they are written, the empty ones aside.
    ///
    /// # Panics
    /// If they are not as many as the file is listed with, or an expected answer it is listed
    /// with is not among them.
    fn vectors(&self) -> Vec<Vector> {
        let mut vectors = vectors_in(self.file, &Self::text(self.file));
        // The self-tests that read it have their own files, which hold no vector.
        for file in self.read_in {
            assert_eq!(vectors_in(file, &Self::text(file)).len(), 0, "{file}");
        }
        vectors.retain(|v| !v.bytes.is_empty());
        assert_eq!(vectors.len(), self.count, "the vectors read from {}", self.file);
        for answer in self.answers {
            let is_it = |v: &Vector| v.field.rsplit('.').next() == Some(answer);
            assert!(vectors.iter().any(is_it), "{}: no {answer}", self.file);
        }
        vectors
    }

    /// The bytes of its vectors of [`SHORTEST`] bytes or more.
    fn long_vectors(&self) -> BTreeSet<Vec<u8>> {
        self.vectors().into_iter().filter(|v| !v.is_short()).map(|v| v.bytes).collect()
    }

    /// Whether `vector` is an expected answer, and not an input.
    fn is_answer(&self, vector: &Vector) -> bool {
        self.answers.contains(&vector.field.rsplit('.').next().unwrap())
    }

    /// Whether `vector` is in the record of a signature that must be refused.
    fn is_refused(&self, vector: &Vector) -> bool {
        self.refused.is_some_and(|refused| vector.is_in(refused))
    }

    /// Where `vector` is in the program: every place, and none if it is not there. One of
    /// [`SHORTEST`] bytes or more is wherever its bytes are ([`places`]). A shorter one is where
    /// its bytes are beside the longer ones of its constant: the compiler orders the fields of a
    /// constant as it likes, but keeps them together, so it is among the bytes that are no
    /// longer vector's and are as close to one of its constant's as the constant has bytes of
    /// shorter ones. One of these places may hold the same bytes by chance, so a shorter vector
    /// is changed one place at a time.
    fn places_of(&self, vector: &Vector) -> Vec<usize> {
        if !vector.is_short() {
            return places(&vector.bytes).to_vec();
        }
        let image = image();
        let in_record: Vec<Vector> =
            self.vectors().into_iter().filter(|v| v.record == vector.record).collect();
        let reach: usize = in_record.iter().filter(|v| v.is_short()).map(|v| v.bytes.len()).sum();
        let mut near = BTreeSet::new();
        for longer in in_record.iter().filter(|v| !v.is_short()) {
            for &start in places(&longer.bytes) {
                // Back from its start and on from its end, over the longer vectors in the way.
                let (mut at, mut left) = (start, reach);
                while left > 0 && at > 0 {
                    at -= 1;
                    match covering(at) {
                        Some((start, _)) => at = start,
                        None => {
                            near.insert(at);
                            left -= 1;
                        }
                    }
                }
                let (mut at, mut left) = (start + longer.bytes.len(), reach);
                while left > 0 && at < image.len() {
                    match covering(at) {
                        Some((_, end)) => at = end,
                        None => {
                            near.insert(at);
                            at += 1;
                            left -= 1;
                        }
                    }
                }
            }
        }
        let len = vector.bytes.len();
        let holds = |&&at: &&usize| {
            (at..at + len).all(|byte| near.contains(&byte))
                && image[at..].starts_with(&vector.bytes)
        };
        near.iter().filter(holds).copied().collect()
    }

    /// The places to change `vector` at, each set at once: every place of one of [`SHORTEST`]
    /// bytes or more together, and each place of a shorter one alone.
    fn changes_of(&self, vector: &Vector) -> Vec<Vec<usize>> {
        let places = self.places_of(vector);
        match vector.is_short() {
            true => places.into_iter().map(|place| vec![place]).collect(),
            false => vec![places],
        }
    }
}

/// The program, built once per test run.
fn build() -> &'static Path {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    BUILT.get_or_init(|| {
        let tmp = Path::new(env!("CARGO_TARGET_TMPDIR"));
        let workspace =
            nested_workspace::copy_workspace("consumers", &tmp.join("known-answers-workspace"));
        // Shared with `two_consumers_tests`, for the disk space; Cargo locks it.
        let target = tmp.join("consumers-target");
        let status = Command::new(env!("CARGO"))
            .args(["build", "--release", "--quiet", "--offline", "-p", PACKAGE])
            .arg("--manifest-path")
            .arg(workspace.join("Cargo.toml"))
            .arg("--target-dir")
            .arg(&target)
            // No `cfg` of this test run's: neither the integrity test nor a corrupted answer.
            .env_remove("CARGO_ENCODED_RUSTFLAGS")
            .env("RUSTFLAGS", "")
            .status()
            .expect("cargo runs");
        assert!(status.success(), "building {PACKAGE} failed");
        target.join("release").join(PACKAGE)
    })
}

/// The program as built, read once per test run.
fn image() -> &'static [u8] {
    static IMAGE: OnceLock<Vec<u8>> = OnceLock::new();
    IMAGE.get_or_init(|| fs::read(build()).unwrap())
}

/// Where the read-only data of the program, its `.rodata` section, is in the file. The constants
/// are there, and a vector's bytes elsewhere are there by chance: 15 zeros and another byte, an
/// IV of AES's, are also two addresses and the start of a size in the ELF file's table of
/// segments for some lengths of the path the sources are at, and the program does not start with
/// those changed.
fn read_only_data() -> Range<usize> {
    let image = image();
    assert!(image.starts_with(b"\x7fELF\x02\x01"), "a 64-bit little-endian ELF file");
    let number = |at: usize, len: usize| {
        image[at..at + len].iter().rev().fold(0, |n, &byte| n << 8 | usize::from(byte))
    };
    // The ELF-64 header's e_shoff, e_shentsize, e_shnum and e_shstrndx, and a section header's
    // sh_name, sh_offset and sh_size.
    let header = |i: usize| number(0x28, 8) + i * number(0x3a, 2);
    let place = |header: usize| (number(header + 0x18, 8), number(header + 0x20, 8));
    let (names, _) = place(header(number(0x3e, 2)));
    let (start, len) = (0..number(0x3c, 2))
        .map(header)
        .find(|&header| image[names + number(header, 4)..].starts_with(b".rodata\0"))
        .map(place)
        .expect("the program has read-only data");
    start..start + len
}

/// Where each vector of [`SOURCES`] of [`SHORTEST`] bytes or more is in the program's
/// [`read_only_data`]: every place, since two constants may hold it, and none if it is not there.
/// A place inside a longer vector is that one's: an SLH-DSA private key's answer holds the seeds
/// that are its inputs, and both changed alike would agree. Found in one pass, once per test run.
fn places(vector: &[u8]) -> &'static [usize] {
    static PLACES: OnceLock<HashMap<Vec<u8>, Vec<usize>>> = OnceLock::new();
    let places = PLACES.get_or_init(|| {
        let mut places: HashMap<Vec<u8>, Vec<usize>> =
            SOURCES.iter().flat_map(Source::long_vectors).map(|v| (v, Vec::new())).collect();
        let mut by_start: HashMap<[u8; SHORTEST], Vec<Vec<u8>>> = HashMap::new();
        for vector in places.keys() {
            by_start.entry(*vector.first_chunk().unwrap()).or_default().push(vector.clone());
        }
        // The longest first, which is then the one a place is given to.
        for vectors in by_start.values_mut() {
            vectors.sort_by_key(|vector| std::cmp::Reverse(vector.len()));
        }
        let Range { start: first, end: last } = read_only_data();
        let image = &image()[..last];
        // The end of the vector that reaches furthest of those found so far.
        let mut end = 0;
        for (at, start) in image.windows(SHORTEST).enumerate().skip(first) {
            for vector in by_start.get(start).into_iter().flatten() {
                if at + vector.len() > end && image[at..].starts_with(vector) {
                    places.get_mut(vector).unwrap().push(at);
                    end = at + vector.len();
                }
            }
        }
        places
    });
    &places[vector]
}

/// The place of a vector of [`SHORTEST`] bytes or more that holds the byte at `at` of the
/// program, from its start to its end, if one does.
fn covering(at: usize) -> Option<(usize, usize)> {
    static COVERED: OnceLock<Vec<(usize, usize)>> = OnceLock::new();
    let covered = COVERED.get_or_init(|| {
        let vectors = SOURCES.iter().flat_map(Source::long_vectors).collect::<BTreeSet<_>>();
        let mut covered: Vec<(usize, usize)> = vectors
            .iter()
            .flat_map(|v| places(v).iter().map(|&start| (start, start + v.len())))
            .collect();
        covered.sort_unstable();
        covered
    });
    // No place is inside another: the last that starts at or before `at` is the only one that
    // can hold it.
    let before = covered.partition_point(|&(start, _)| start <= at);
    covered[..before].last().copied().filter(|&(_, end)| at < end)
}

/// A copy of the program, private to the test `name`, that vectors are changed in.
struct Program {
    path: PathBuf,
}

impl Program {
    fn copy_for(name: &str) -> Self {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("release-known-answer-tests");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(name);
        fs::copy(build(), &path).unwrap();
        Self { path }
    }

    /// Runs `algorithm`'s self-test, or every one, as [`run`](Self::run), with one bit of
    /// `vector` changed at each of `places` in the program, then puts it back. The bit is not
    /// the lowest of its byte, which is a parity bit in a DES key.
    fn run_changed(
        &self,
        vector: &[u8],
        places: &[usize],
        algorithm: Option<SelfTestedAlgorithm>,
    ) -> Result<(), String> {
        let write = |byte: u8| {
            let file = File::options().write(true).open(&self.path).unwrap();
            for &at in places {
                file.write_all_at(&[byte], at as u64).unwrap();
            }
        };
        write(vector[0] ^ 0x02);
        let result = self.run(algorithm);
        write(vector[0]);
        result
    }

    /// Runs `algorithm`'s self-test, or every one if `None`. `Err` with what was reported if it
    /// failed.
    fn run(&self, algorithm: Option<SelfTestedAlgorithm>) -> Result<(), String> {
        loop {
            let mut command = Command::new(&self.path);
            match command.args(algorithm.map(SelfTestedAlgorithm::name)).output() {
                // Another test's child may hold this file open for writing until it execs.
                Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                output => {
                    let output = output.unwrap();
                    if output.status.success() {
                        assert_eq!(output.stdout, b"passed\n");
                        return Ok(());
                    }
                    return Err(String::from_utf8(output.stderr).unwrap().trim().to_string());
                }
            }
        }
    }
}

/// What the program prints when `algorithm`'s known-answer test fails.
fn mismatch(algorithm: SelfTestedAlgorithm) -> String {
    format!("{:?}", SelfTestError::KnownAnswerMismatch(algorithm))
}

// A self-test added to the module without its vectors being tested here fails this.
#[test]
fn every_self_tested_algorithm_has_its_vectors_tested() {
    let sourced: Vec<_> = SOURCES.iter().flat_map(|s| s.algorithms).copied().collect();
    for algorithm in SELF_TESTED {
        // The pre-operational self-tests have no known answer in the sources.
        if !matches!(
            algorithm,
            SelfTestedAlgorithm::SoftwareIntegrity | SelfTestedAlgorithm::ModuleIntegrity
        ) {
            assert!(sourced.contains(algorithm), "{}", algorithm.name());
        }
    }
}

/// The forms a vector is written in, each read, and one this test does not read, refused.
#[test]
fn a_vector_is_read_in_each_form_it_is_written_in() {
    let read = |source: &str| -> Vec<(String, Vec<u8>)> {
        vectors_in("a test", source)
            .into_iter()
            .map(|v| (format!("{}.{}", v.record, v.field), v.bytes))
            .collect()
    };
    let source = "struct Kat<const N: usize = 3> { a: [u8; N] }\n\
        const LEN: usize = 3;\n\
        const NAME: &str = \"[a name]\";\n\
        static STATUS: Cell = Cell::new(Algorithm::A);\n\
        const KAT: Kat = Kat {\n    a: [0x01, 0x02, // a comment\n 0x03],\n    b: [0x0b; 4],\n    \
        c: *b\"Hi\",\n    d: Inner { e: [0xffu8; 2], f: [] },\n    g: 634,\n    h: OTHER,\n};\n\
        pub(crate) static OTHER: [u8; 2] = [0xaa, 0xbb];\n\
        const PCT_MESSAGE: &[u8] = b\"not a known answer\";\n\
        const SELF_TEST_KAT: Kat = {\n    let mut kat = KAT;\n    kat.a[0] ^= 0x01;\n    kat\n};\n\
        mod tests {\n    const UNIT: [u8; 1] = [0x00];\n}\n";
    assert_eq!(
        read(source),
        [
            ("KAT.a".to_string(), vec![1, 2, 3]),
            ("KAT.b".to_string(), vec![0x0b; 4]),
            ("KAT.c".to_string(), b"Hi".to_vec()),
            ("KAT.d.e".to_string(), vec![0xff; 2]),
            ("KAT.d.f".to_string(), vec![]),
            ("OTHER.OTHER".to_string(), vec![0xaa, 0xbb]),
        ]
    );
    for unread in [
        "const KAT: Kat = Kat { a: [0x01, 2] };",
        "const KAT: Kat = Kat { a: [1, 2] };",
        "const KAT: [u8; 2] = [1, 2];",
        "const KAT: &[u8] = \"ab\".as_bytes();",
        "const KAT: Kat = Kat { a: [0x01; LEN] };",
        "const KAT: Kat = Kat { a: *b\"a\\n\" };",
        "const KAT: Kat = Kat { a: &[0x01] };",
        "const KAT: Kat = Kat { a: hex(\"0x01\") };",
        "const KAT: [[u8; 1]; 2] = [[0x01], [0x02]];",
        "const KAT: Kat = make([0x01]);",
    ] {
        assert!(std::panic::catch_unwind(|| vectors_in("a test", unread)).is_err(), "{unread}");
    }
}

/// A constant is read whatever its visibility, the attribute ahead of it and the generic
/// arguments of its type, and one that is not read is refused: none is passed over.
#[test]
fn a_constant_is_read_however_it_is_declared() {
    let read = |source: &str| -> Vec<(String, Vec<u8>)> {
        vectors_in("a test", source).into_iter().map(|v| (v.record, v.bytes)).collect()
    };
    let vector = |name: &str| (name.to_string(), vec![1, 2]);
    for (declared, name) in [
        ("pub const A: [u8; 2] = [0x01, 0x02];", "A"),
        ("pub(super) const B: [u8; 2] = [0x01, 0x02];", "B"),
        ("pub(in crate::x) static C: [u8; 2] = [0x01, 0x02];", "C"),
        ("    pub(crate) static mut D: [u8; 2] = [0x01, 0x02];", "D"),
        ("#[rustfmt::skip] const E: [u8; 2] = [0x01, 0x02];", "E"),
        ("#[rustfmt::skip]\n#[allow(dead_code)] pub(self) const F: [u8; 2] = [0x01, 0x02];", "F"),
        ("const G: Kat<2> = Kat::<2> { a: [0x01, 0x02] };", "G"),
        ("const H: Kat<2, 3> = Kat::<2, 3> {\n    a: [0x01, 0x02],\n    b: 3,\n};", "H"),
        ("const I: Kat<[u8; 2]> = Kat { a: [0x01, 0x02] };", "I"),
        ("const J: Kat = Kat { a: [0x01, 0x02] }; fn f<const N: usize>() {}", "J"),
    ] {
        assert_eq!(read(declared), [vector(name)], "{declared}");
    }
    // What is not a constant, or holds no vector, among them the forms above.
    let none = "pub(crate) const fn gated<C: Curve>() -> bool {\n    true\n}\n\
        pub(in crate::x) const NOT_OPERATIONAL: &str = \"[x] cannot be used\";\n\
        pub(in crate::x) fn agree<P, const CT_LEN: usize>(sk: &Key<P>) {}\n\
        fn sign<\n    const N: usize,\n    const M: usize = 3,\n    const L: usize>() {\n    \
        let mut encoded = [0x04u8; 65];\n    encoded[N - 1] ^= 0x01;\n}\n\
        trait T {\n    const LEN: usize;\n    const MORE: bool = Self::LEN > 3;\n}\n\
        #[cfg(feature = \"x\")]\npub static STATUS: Cell<3> = Cell::<3>::new(Algorithm::A);\n\
        pub const RENAMED: [u8; 2] = OTHER;\n\
        impl P for X {\n    const OID: &[u8] = SHA512::OID;\n}\n";
    assert_eq!(read(none), []);

    for unread in [
        // No bracket in the value of an array.
        "const A: [u8; 9] = u72::to_be_bytes(5);",
        "pub(super) const A: [u8; 2] = OTHER.a;",
        // A value with no end that is read.
        "const A: [u8; 2] = [0x01, 0x02]",
        "const A: Kat = Kat { a: [0x01, 0x02] },",
        "const A: Kat<2> = Kat<2> { a: [0x01, 0x02] };",
        "const A: [u8; 2];",
        "const A: [u8; 2], B: u8 = 3;",
        // A constant in a form that is not known for one: its `0x` are in no vector read.
        "const\n    A: [u8; 2] = [0x01, 0x02];",
        "pub unsafe static A: [u8; 2] = [0x01, 0x02];",
        "kat! { A = [0x01, 0x02] }",
        "mod kat { const A: [u8; 2] = [0x01, 0x02]; }",
        "const A: [u8; 1] = [0x01]; const B: [u8; 1] = [0x02];",
        "const A: Kat = make(0x01, 0x02);",
        "const A: u16 = 0x0102;",
        "fn f() {\n    let expected = [0x01, 0x02];\n}",
        "fn f() {\n    check(&[0x01, 0x02]);\n}",
    ] {
        let refused = std::panic::catch_unwind(|| vectors_in("a test", unread)).is_err();
        assert!(refused, "{unread}");
    }
}

/// Each self-test hands its vectors to its known-answer test through `opaque`: one call for
/// each algorithm of the file.
#[test]
fn every_self_test_reads_its_vectors_through_opaque() {
    for source in SOURCES {
        let calls = |file: &str| {
            let text = Source::text(file);
            without_comments(text.split("mod tests {").next().unwrap()).matches("opaque(").count()
        };
        if source.read_in.is_empty() {
            assert_eq!(calls(source.file), source.algorithms.len(), "{}", source.file);
        } else {
            assert_eq!(source.read_in.len(), source.algorithms.len(), "{}", source.file);
            for file in source.read_in {
                assert_eq!(calls(file), 1, "{file}");
            }
        }
    }
}

#[test]
fn every_vector_is_in_the_release_binary() {
    let program = Program::copy_for("present");
    assert_eq!(program.run(None), Ok(()));
    for source in SOURCES {
        for vector in source.vectors() {
            let places = source.places_of(&vector);
            assert!(!places.is_empty(), "{}: {vector:02x?}", source.file);
        }
    }
}

#[test]
fn a_vector_changed_in_the_release_binary_fails_its_self_test() {
    let program = Program::copy_for("changed");
    for source in SOURCES {
        let mut failed = BTreeSet::new();
        let (mut inputs, mut answers) = (0, 0);
        for vector in source.vectors() {
            let mut noticed = false;
            for places in source.changes_of(&vector) {
                for &algorithm in source.algorithms {
                    match program.run_changed(&vector.bytes, &places, Some(algorithm)) {
                        Ok(()) => {}
                        Err(e) => {
                            assert_eq!(e, mismatch(algorithm), "{}: {vector:02x?}", source.file);
                            noticed = true;
                            failed.insert(algorithm.name());
                        }
                    }
                }
            }
            assert!(noticed || source.is_refused(&vector), "{}: {vector:02x?}", source.file);
            if noticed {
                match source.is_answer(&vector) {
                    true => answers += 1,
                    false => inputs += 1,
                }
            }
        }
        // An input as well as an expected answer: a self-test that read its inputs from a copy
        // the compiler had made would still notice a changed answer.
        assert!(inputs > 0 && answers > 0, "{}: {inputs} inputs, {answers} answers", source.file);
        // Where two self-tests share a file, each may leave some of its vectors to the other,
        // but none may leave them all.
        assert_eq!(failed.len(), source.algorithms.len(), "{}: only {failed:?}", source.file);
    }
}

#[test]
fn a_vector_changed_in_the_release_binary_fails_power_on() {
    let program = Program::copy_for("power-on");
    let mut earlier = BTreeSet::new();
    for source in SOURCES {
        let vectors = source.long_vectors();
        // One that no self-test before this file's reads, or that one would fail first.
        let reported = vectors
            .difference(&earlier)
            .find_map(|vector| program.run_changed(vector, places(vector), None).err())
            .unwrap_or_else(|| panic!("{}: power-on passed with every change", source.file));
        assert!(source.algorithms.iter().any(|a| reported == mismatch(*a)), "{reported}");
        earlier.extend(vectors);
    }
}
