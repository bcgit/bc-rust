//! FrodoKEM's `-AES` parameter sets in a process that cannot use AES, because its
//! `BC_AES_ENGINE` names no engine: the operations that generate A panic, with the reason, and
//! the `-SHAKE` sets are untouched. The variable is read once per process, so the one test here
//! starts this binary again with it set, and the child reports what each operation did.

#![cfg(feature = "std")]

use bouncycastle_core::traits::KeyPairGenerator;
use bouncycastle_pqc::frodokem::{FrodoKEM976AESPrivateKey, FrodoKEM976SHAKEPrivateKey};
use bouncycastle_rng::HashDRBG_SHA512;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::process::Command;

const CHILD: &str = "FRODOKEM_AES_REFUSED_CHILD";
const VARIABLE: &str = "BC_AES_ENGINE";

/// What `f` did, on a line of its own: `label=ok`, or `label=panic: ` and the message.
fn report(label: &str, f: impl FnOnce()) {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(()) => println!("\n{label}=ok"),
        Err(payload) => {
            let message = payload.downcast::<String>().expect("a formatted panic message");
            println!("\n{label}=panic: {message}");
        }
    }
}

#[test]
fn the_child_reports_each_operation() {
    if std::env::var(CHILD).is_err() {
        return;
    }
    let mut rng = HashDRBG_SHA512::new_from_os();
    report("shake.keygen", || drop(FrodoKEM976SHAKEPrivateKey::generate(&mut rng).unwrap()));
    report("aes.keygen", || drop(FrodoKEM976AESPrivateKey::generate(&mut rng)));
    // With the `fips` feature that refusal failed the AES self-test, and what follows is
    // refused at the module-wide gate instead (`frodokem_fips_failure_tests`).
    #[cfg(not(feature = "fips"))]
    {
        use bouncycastle_core::kem_key::EncapsulatingKey;
        use bouncycastle_core::traits::PublicKey;
        use bouncycastle_pqc::frodokem::{FRODOKEM976_PK_LEN, FrodoKEM976AESPublicKey};
        use bouncycastle_pqc::frodokem_lowmemory::FrodoKEM976AESSeedPrivateKey;
        report("aes.lowmemory.keygen", || drop(FrodoKEM976AESSeedPrivateKey::generate(&mut rng)));
        let pk = FrodoKEM976AESPublicKey::from_bytes(&[0x5a; FRODOKEM976_PK_LEN]).unwrap();
        report("aes.encaps", || drop(pk.encaps(&mut rng, ())));
        #[cfg(feature = "alloc")]
        report("aes.expand", || {
            drop(bouncycastle_pqc::frodokem::FrodoKEM976AESPublicKeyExpanded::from(&pk))
        });
    }
}

#[test]
fn the_aes_sets_panic_with_the_reason_and_the_shake_sets_run() {
    if std::env::var(CHILD).is_ok() {
        return;
    }
    let this_binary = std::env::current_exe().expect("the test binary's path");
    let child = Command::new(this_binary)
        .args(["--exact", "the_child_reports_each_operation", "--test-threads", "1"])
        .arg("--nocapture")
        .env(CHILD, "1")
        .env(VARIABLE, "no-such-engine")
        .output()
        .expect("the test binary runs");
    let stdout = String::from_utf8_lossy(&child.stdout);
    assert!(child.status.success() && stdout.contains("1 passed"), "{stdout}");
    let reported = |label: &str| {
        let line = stdout.lines().find(|line| line.starts_with(&format!("{label}=")));
        line.unwrap_or_else(|| panic!("no {label} in {stdout}")).to_string()
    };
    assert_eq!(reported("shake.keygen"), "shake.keygen=ok");
    let mut refused = vec!["aes.keygen"];
    if cfg!(not(feature = "fips")) {
        refused.extend(["aes.lowmemory.keygen", "aes.encaps"]);
        if cfg!(feature = "alloc") {
            refused.push("aes.expand");
        }
    }
    for label in refused {
        let line = reported(label);
        assert!(line.starts_with(&format!("{label}=panic: AES cannot be used: ")), "{line}");
        assert!(line.contains(VARIABLE), "{line}");
    }
}
