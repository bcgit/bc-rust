//! Interoperation with bc-java over LMS and HSS keys, and what they sign in certificates, CRLs,
//! certification requests and CMS, when `BC_JAVA_CLASSPATH` names its provider, util and pkix
//! jars and `java` (11 or later, which runs a source file) is on the path
//! (`tests/bc_java/LmsInterop.java`). `tests/algorithms/lms.rs` makes the same checks of files bc-java
//! wrote earlier.
#![cfg(feature = "lms")]

use std::process::Command;

use bouncycastle_pkix::asn1::encode_to_slice;
use bouncycastle_pkix::x509::Certificate;
use bouncycastle_pkix::x509::algorithms::SubjectPublicKey;
use bouncycastle_pqc::lms::HSSPublicKey;

use super::lms_common;
use super::scratch_common;

use scratch_common::ScratchDir;

/// What `LmsInterop.java` prints with `args`, or `None` without a class path.
fn bc_java(args: &[&str]) -> Option<String> {
    let Ok(classpath) = std::env::var("BC_JAVA_CLASSPATH") else {
        eprintln!("BC_JAVA_CLASSPATH not set; skipping the bc-java cross-check");
        return None;
    };
    let source = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/bc_java/LmsInterop.java");
    let output =
        Command::new("java").args(["-cp", &classpath, source]).args(args).output().expect("java");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    Some(String::from_utf8(output.stdout).unwrap())
}

/// What bc-java signs with new keys verifies here, and it reads the keys as they are written
/// here to the same encoding and number of levels.
#[test]
fn signed_by_bc_java_with_new_keys() {
    let directory = ScratchDir::new("lms-bc-java");
    if bc_java(&["make", directory.to_str().unwrap()]).is_none() {
        return;
    }
    let read = |name: &str| std::fs::read(directory.join(name)).unwrap();
    lms_common::check(&read);

    let (mut written, mut expected) = (Vec::new(), String::new());
    for (name, _, _, _) in lms_common::FAMILIES {
        for levels in 1..=2 {
            let der = read(&format!("{name}-l{levels}.crt"));
            let pk: HSSPublicKey = Certificate::from_der(&der).unwrap().public_key().unwrap();
            let mut scratch = [0u8; HSSPublicKey::SPKI_SCRATCH_LEN];
            let mut out = [0u8; 128];
            let spki = encode_to_slice(&pk.to_spki(&mut scratch).unwrap(), &mut out).unwrap();
            written.push(spki.iter().map(|b| format!("{b:02x}")).collect::<String>());
            expected += &format!("{} {levels}\n", written.last().unwrap());
        }
    }
    let args: Vec<&str> = ["key"].into_iter().chain(written.iter().map(String::as_str)).collect();
    assert_eq!(bc_java(&args).unwrap(), expected);
}
