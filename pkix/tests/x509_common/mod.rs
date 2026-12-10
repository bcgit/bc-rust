//! Test data from `bc-test-data`, cloned beside the repository (and reached as
//! `/tmp/bc-test-data` under `cargo mutants`; see CLAUDE.md), and a DER assembler for the
//! hand-made encodings.
#![allow(dead_code)]

use std::path::PathBuf;
use std::sync::Once;

const BC_TEST_DATA_ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../bc-test-data");

static WARNED: Once = Once::new();

/// The path of `bc-test-data/<rel>`, or `None` (after a one-time warning) if bc-test-data
/// is not cloned beside this repository.
pub fn bc_test_data(rel: &str) -> Option<PathBuf> {
    let root = PathBuf::from(BC_TEST_DATA_ROOT);
    if !root.is_dir() {
        WARNED.call_once(|| {
            eprintln!("warning: bc-test-data not found at {BC_TEST_DATA_ROOT}; skipping");
        });
        return None;
    }
    Some(root.join(rel))
}

/// The bytes of `bc-test-data/<rel>`; panics if bc-test-data is present but the file is not.
pub fn bc_test_data_bytes(rel: &str) -> Option<Vec<u8>> {
    let path = bc_test_data(rel)?;
    Some(std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display())))
}

/// Every `.crt` under `bc-test-data/PKITS/certs`, by name, sorted.
pub fn pkits_certs() -> Option<Vec<(String, Vec<u8>)>> {
    let dir = bc_test_data("PKITS/certs")?;
    let mut certs: Vec<(String, Vec<u8>)> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|entry| entry.expect("directory entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "crt"))
        .map(|path| {
            let name = path.file_name().expect("a file name").to_string_lossy().into_owned();
            let der = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            (name, der)
        })
        .collect();
    certs.sort();
    Some(certs)
}

/// One `bc-test-data/PKITS/certs/<name>`.
pub fn pkits_cert(name: &str) -> Option<Vec<u8>> {
    bc_test_data_bytes(&format!("PKITS/certs/{name}"))
}

/// One DER TLV with a definite length, for contents under 65 536 bytes.
pub fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = contents.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len < 0x100 {
        out.extend_from_slice(&[0x81, len as u8]);
    } else {
        out.extend_from_slice(&[0x82, (len >> 8) as u8, len as u8]);
    }
    out.extend_from_slice(contents);
    out
}

/// A SEQUENCE of the given parts.
pub fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

/// `hex` with spaces, as bytes.
pub fn hex(text: &str) -> Vec<u8> {
    bouncycastle_core::hex::decode(text.split_whitespace().collect::<String>()).expect("hex")
}

/// The bytes of the first `-----BEGIN <label>-----` block of a PEM text.
pub fn pem_block(text: &str, label: &str) -> Vec<u8> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start = text.find(&begin).expect("BEGIN line") + begin.len();
    let stop = text[start..].find(&end).expect("END line") + start;
    let body: String = text[start..stop].split_whitespace().collect();
    bouncycastle_core::base64::decode(body).expect("base64")
}

/// The text of `bc-test-data/pkix/cert/mldsa/<name>`.
pub fn mldsa_pem(name: &str) -> Option<String> {
    bc_test_data_bytes(&format!("pkix/cert/mldsa/{name}"))
        .map(|bytes| String::from_utf8(bytes).expect("UTF-8 PEM"))
}

/// The text of `bc-test-data/tls/credentials/<name>`.
pub fn tls_credentials_pem(name: &str) -> Option<String> {
    bc_test_data_bytes(&format!("tls/credentials/{name}"))
        .map(|bytes| String::from_utf8(bytes).expect("UTF-8 PEM"))
}

/// The DER of `bc-test-data/c509/<name>_x509.hex`.
pub fn c509_der(name: &str) -> Option<Vec<u8>> {
    bc_test_data_bytes(&format!("c509/{name}_x509.hex"))
        .map(|bytes| hex(&String::from_utf8(bytes).expect("hex text")))
}
