//! Argon2id on threads: the tag is that of one thread whatever the number, and when the system
//! will not start one.

use bouncycastle_core::hex::decode as hex_decode;
use bouncycastle_core::key_material::{KeyMaterial, KeyMaterialTrait, KeyType};
use bouncycastle_digest::argon2::{Argon2Params, Argon2id};
use std::num::NonZeroUsize;

#[path = "argon2_common/mod.rs"]
mod common;
use common::{
    RFC_9106_PASSWORD, RFC_9106_SALT, RFC_9106_TAG, password, rfc_9106, rfc_9106_secret, stale,
};
#[path = "argon2_vectors/mod.rs"]
mod vectors;
use vectors::{VECTORS, input};

fn threads(n: usize) -> NonZeroUsize {
    NonZeroUsize::new(n).unwrap()
}

fn rfc_9106_tag(max_threads: usize) {
    let secret = rfc_9106_secret();
    let argon2 = rfc_9106(&secret).with_max_threads(threads(max_threads));
    assert_eq!(argon2.max_threads().get(), max_threads);
    let mut tag = stale::<32>();
    let p = password(&RFC_9106_PASSWORD);
    assert_eq!(argon2.derive_key_out(&p, &RFC_9106_SALT, 32, &mut tag), Ok(32));
    assert_eq!(tag.ref_to_bytes(), hex_decode(RFC_9106_TAG).unwrap(), "{max_threads} threads");
}

#[test]
fn rfc_9106_section_5_3_at_every_number_of_threads() {
    for n in [1, 2, 3, 4, 5, usize::MAX] {
        rfc_9106_tag(n);
    }
}

/// From one thread to one more than there are lanes, in memory that is wiped after each.
#[test]
fn bc_java_answers_at_every_number_of_threads() {
    for (i, (m, t, p, [pw_len, s_len, k_len, x_len], expected)) in VECTORS.iter().enumerate() {
        let expected = hex_decode(expected).unwrap();
        let params = Argon2Params::new(*m, *t, *p).unwrap();
        let (k, x) = (input(2, *k_len), input(3, *x_len));
        let k = KeyMaterial::<200>::from_bytes_as_type(&k, KeyType::Unknown).unwrap();
        let mut argon2 = Argon2id::new(params).with_associated_data(&x);
        if *k_len > 0 {
            argon2 = argon2.with_secret(&k).unwrap();
        }
        let (pw, salt) = (password(&input(0, *pw_len)), input(1, *s_len));
        for n in 1..=*p as usize + 1 {
            let mut work = vec![0xEEu8; params.work_len()];
            let mut tag = KeyMaterial::<1024>::new();
            argon2
                .with_max_threads(threads(n))
                .derive_key_with_memory_out(&pw, &salt, expected.len(), &mut work, &mut tag)
                .unwrap();
            assert_eq!(tag.ref_to_bytes(), expected, "row {i}, {n} threads");
            assert!(work.iter().all(|b| *b == 0), "row {i}, {n} threads");
        }
    }
}

/// The environment variable by which the test below tells the process it runs to be the one that
/// cannot start a thread.
const NO_THREADS: &str = "BC_ARGON2_TEST_NO_THREADS";

/// A derivation that asks for four threads in a process that can start none gives the same tag. The
/// process is this test run again with `RUST_MIN_STACK` at a size no thread can have.
#[cfg(all(target_os = "linux", target_pointer_width = "64"))]
#[test]
fn threads_that_cannot_be_started_change_nothing() {
    if std::env::var_os(NO_THREADS).is_some() {
        assert!(std::thread::Builder::new().spawn(|| ()).is_err(), "a thread was started");
        return rfc_9106_tag(4);
    }
    let run = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "threads_that_cannot_be_started_change_nothing", "--test-threads=1"])
        .env(NO_THREADS, "1")
        .env("RUST_MIN_STACK", (1u64 << 50).to_string())
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&run.stdout);
    assert!(run.status.success() && said.contains("1 passed"), "{said}");
}
