//! The AES engines against one another through ordinary keys: GCM, GMAC, CTR and CBC decryption
//! over the three key sizes give the same bytes under every engine cap this machine can run,
//! from the portable engine to the widest the CPU has. The cap is the process's, so the one
//! test here starts this binary again once per cap (`BC_AES_ENGINE`), and the child prints the
//! engine it ran and its outputs.
//!
//! This is the comparison a build with `fips` can make: there a key on an engine named in its
//! type is refused unless the process runs that engine, so `aes_hardware_agreement_tests` and
//! the other tests that name `Bitsliced` are built without the feature, and each child here
//! runs the AES self-test on its own engine first.

#![cfg(feature = "std")]

use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::symmetric_key::{
    AEADDecryptionKey, AEADEncryptionKey, BlockDecryptionKey, FromKeyMaterial,
    NonceMACGenerationKey, SymmetricDecryptionKey,
};
use bouncycastle_core::traits::StreamCipherDecryptor;
use bouncycastle_symmetric::aes::{AES128Key, AES192Key, AES256Key, engine_name, engine_refusal};
use bouncycastle_symmetric::modes::{Blocks, CBC, CTR, GCM, GMAC};
use std::fmt::Write;
use std::process::Command;

const CHILD: &str = "ENGINE_AGREEMENT_CHILD";
const VARIABLE: &str = "BC_AES_ENGINE";

/// Message lengths around every step of the kernels: one, two, four, eight and sixteen blocks,
/// two groups of sixteen, and the partial blocks beside them.
const LENGTHS: [usize; 20] =
    [0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256, 257, 511, 513, 1000];

/// `len` bytes that depend on `seed`.
fn bytes(seed: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed) ^ (i >> 8) as u8).collect()
}

fn hex(out: &mut String, label: &str, data: &[u8]) {
    write!(out, "{label}=").unwrap();
    for byte in data {
        write!(out, "{byte:02x}").unwrap();
    }
    out.push('\n');
}

/// The outputs of each service over a key of `$len` bytes, appended to `$out`.
macro_rules! services {
    ($out:expr, $key:ident, $len:literal) => {{
        let key_bytes: [u8; $len] = core::array::from_fn(|i| 0xa0 ^ (i as u8).wrapping_mul(7));
        let cipher =
            KeyMaterial::<$len>::from_bytes_as_type(&key_bytes, KeyType::SymmetricCipherKey)
                .expect("a cipher key");
        let mac = KeyMaterial::<$len>::from_bytes_as_type(&key_bytes, KeyType::MACKey)
            .expect("a MAC key");
        let gcm = $key::<GCM>::from_key_material(&cipher).expect("a GCM key");
        let ctr = $key::<CTR>::from_key_material(&cipher).expect("a CTR key");
        let cbc = $key::<CBC<Blocks>>::from_key_material(&cipher).expect("a CBC key");
        let gmac = $key::<GMAC>::from_key_material(&mac).expect("a GMAC key");
        for (i, len) in LENGTHS.into_iter().enumerate() {
            let label = format!("aes{}.{len}", $len * 8);
            let (pt, aad) = (bytes(i as u8, len), bytes(0x55, LENGTHS[LENGTHS.len() - 1 - i]));
            let mut ct = vec![0u8; len];
            let (written, tag) =
                gcm.encrypt_detached_nonce_out(&[i as u8; 12], &aad, &pt, &mut ct).expect("GCM");
            assert_eq!(written, len);
            let mut back = vec![0u8; len];
            gcm.decrypt_detached_out(&[i as u8; 12], &aad, &ct, &tag, &mut back)
                .expect("GCM decryption");
            assert_eq!(back, pt, "{label}");
            hex($out, &format!("{label}.gcm"), &ct);
            hex($out, &format!("{label}.gcm.tag"), &tag);

            hex($out, &format!("{label}.gmac"), &gmac.mac_nonce(&[i as u8; 12], &pt));

            let mut stream = pt.clone();
            ctr.create_decryptor(&[i as u8; 12]).do_decrypt_inplace(&mut stream).expect("CTR");
            hex($out, &format!("{label}.ctr"), &stream);

            let mut blocks = pt.clone();
            blocks.truncate(len / 16 * 16);
            cbc.decrypt_inplace(&[i as u8; 16], &mut blocks).expect("CBC decryption");
            hex($out, &format!("{label}.cbc"), &blocks);
        }
    }};
}

/// The child: the engine this process runs and what it computes, or that its cap was refused.
#[test]
fn the_child_prints_its_engine_and_its_outputs() {
    if std::env::var(CHILD).is_err() {
        return;
    }
    if engine_refusal().is_some() {
        println!("\nrefused");
        return;
    }
    let mut out = String::new();
    services!(&mut out, AES128Key, 16);
    services!(&mut out, AES192Key, 24);
    services!(&mut out, AES256Key, 32);
    // On lines of their own, after the harness's `test ... ` prefix.
    println!("\nengine={}\n{out}end", engine_name());
}

/// What a child under `cap` printed: its engine and its outputs, or `None` where the build
/// refuses the cap (another architecture's, or one below what the build declares).
fn run(cap: &str) -> Option<(String, String)> {
    let this_binary = std::env::current_exe().expect("the test binary's path");
    let child = Command::new(this_binary)
        .args(["--exact", "the_child_prints_its_engine_and_its_outputs", "--test-threads", "1"])
        .arg("--nocapture")
        .env(CHILD, "1")
        .env(VARIABLE, cap)
        .output()
        .expect("the test binary runs");
    let stdout = String::from_utf8_lossy(&child.stdout);
    assert!(
        child.status.success() && stdout.contains("1 passed"),
        "{VARIABLE}={cap}: {stdout}{}",
        String::from_utf8_lossy(&child.stderr)
    );
    if stdout.lines().any(|line| line == "refused") {
        return None;
    }
    let from = stdout.find("engine=").unwrap_or_else(|| panic!("{cap}: no engine in {stdout}"));
    let (engine, outputs) = stdout[from..].split_once('\n').expect("the engine's line");
    let outputs = &outputs[..outputs.find("\nend").expect("the end of the outputs")];
    Some((engine.to_string(), outputs.to_string()))
}

#[test]
fn every_engine_this_machine_runs_gives_the_same_bytes() {
    if std::env::var(CHILD).is_ok() {
        return;
    }
    let ran: Vec<(&str, String, String)> =
        ["portable", "x86-aesni", "x86-vaes", "x86-avx512", "arm64-aes", "full"]
            .into_iter()
            .filter_map(|cap| run(cap).map(|(engine, outputs)| (cap, engine, outputs)))
            .collect();
    // `full` is refused by no build.
    let (_, widest, expected) = ran.last().expect("the uncapped child ran");
    // Four services at each length and key size, GCM's with its tag.
    assert_eq!(expected.lines().count(), 3 * LENGTHS.len() * 5);
    for (cap, engine, outputs) in &ran {
        assert_eq!(outputs, expected, "{cap} ({engine}) against full ({widest})");
    }
    // The portable engine was one of them wherever the build can select it, and it is another
    // engine than the CPU's where the CPU has one.
    if let Some((_, engine, _)) = ran.iter().find(|(cap, ..)| *cap == "portable") {
        assert_eq!(engine, "engine=portable");
    }
    println!(
        "compared {:?}",
        ran.iter().map(|(cap, engine, _)| (*cap, &engine[7..])).collect::<Vec<_>>()
    );
}
