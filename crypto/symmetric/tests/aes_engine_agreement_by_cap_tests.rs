//! The AES engines against one another through ordinary keys: GCM, GMAC, CTR and CBC decryption
//! over the three key sizes, and the default engine's raw block calls at one, two, four, eight and
//! sixteen blocks in both directions, give the same bytes under every engine cap this machine can
//! run, from the portable engine to the widest the CPU has. The cap is the process's, so the one
//! test here starts this binary again once per cap (`BC_AES_ENGINE`), and the child prints the
//! engine it ran and its outputs. GCM's and GMAC's GHASH runs on the tier the cap leaves as well
//! (`aes::engine_cap::detect`), so the `portable` child hashes on the portable multiplier: unlike
//! a key over `Bitsliced` in an uncapped process, which still hashes on the CPU's GHASH kernel,
//! that child is portable in AES and GHASH both.
//!
//! This is the comparison a build with `fips` can make: there a key on an engine named in its
//! type is refused unless the process runs that engine, so `aes_hardware_agreement_tests` and
//! the other tests that name `Bitsliced` are built without the feature, and each child here
//! runs the AES self-test on its own engine first.
//!
//! The raw block calls are here because no mode calls the 8- and 16-block inverse calls
//! (`decrypt_8blocks`, `decrypt_16blocks`), and with `fips` this is the only test that compares
//! them, and the forward ones, with the portable engine.
//!
//! Every child's outputs are also checked against [`PINS`], a SHA-256 of each service's lines
//! at each key size as the portable engine computed them. That keeps a portable side in the
//! builds where no child can run it: one that declares the AES instructions, whose cap refuses
//! `portable` (`EngineCapError::BelowDeclared`), and one with `fips`, where the tests that name
//! `Bitsliced` are compiled out (`common/engine_pins.rs` has what a pin shows and how one is
//! made). Correctness is anchored by the known-answer suites (`aes_gcm_bc-test-data`,
//! `aes_gmac_bc-test-data`, `aes_ctr_bc-test-data` and `aes_cbc_bc-test-data` over the NIST
//! vectors, `aes_gcm_wycheproof`, `aes_gmac_wycheproof` and `aes_cbc_wycheproof`, and
//! `aes_gcm_bc_java_tests` and `aes_ctr_bc_java_tests`; for the block calls `aes_fips197_tests`
//! and `aes_ecb_bc-test-data`), which run on whichever engine the build uses.

#![cfg(feature = "std")]

#[path = "common/split_input.rs"]
#[allow(dead_code, reason = "`engine_pins` names it; nothing here is fed in pieces")]
mod split_input;

#[path = "common/engine_pins.rs"]
#[allow(dead_code, reason = "the digest alone is used: the pins here are of a child's lines")]
mod engine_pins;

use bouncycastle_core::hazmat::{BlockPermutation, KeyExpansion};
use bouncycastle_core::key_material::{KeyMaterial, KeyType};
use bouncycastle_core::symmetric_key::{
    AEADDecryptionKey, AEADEncryptionKey, BlockDecryptionKey, FromKeyMaterial,
    NonceMACGenerationKey, SymmetricDecryptionKey,
};
use bouncycastle_core::traits::StreamCipherDecryptor;
use bouncycastle_symmetric::aes::hazmat::{AES128Internal, AES192Internal, AES256Internal};
use bouncycastle_symmetric::aes::{AES128Key, AES192Key, AES256Key, engine_name, engine_refusal};
use bouncycastle_symmetric::modes::{Blocks, CBC, CTR, GCM, GMAC};
use std::fmt::Write;
use std::process::Command;

const CHILD: &str = "ENGINE_AGREEMENT_CHILD";
/// Set, the parent prints each child's digests as a `PINS` table, for making the pins.
const PRINT_PINS: &str = "ENGINE_AGREEMENT_PRINT_PINS";

/// The SHA-256 of each service's lines at each key size, as the portable engine printed them
/// (`common/engine_pins.rs`): each line with its newline, in order, GCM's ciphertext and tag
/// lines together, and the block calls' forward lines (`block-enc`) and inverse lines
/// (`block-dec`) apart.
const PINS: [(&str, u32, &str); 18] = [
    ("gcm", 128, "09071fc31823f1347959946d3ad67043465fbbed4ee933b0e4ef6944bae7e9b6"),
    ("gmac", 128, "042795aa96fefee52b3bf8cb25a283bcceb73f239ed50e7efaa92ad1c2402e3e"),
    ("ctr", 128, "1db57de58f7146724909518ac22a0b68729bdab28ff839cebcf4e5cc6841a5e4"),
    ("cbc", 128, "672f782564da7cac8d6adc0b39ace6faf9a0735e73150aab343338bb1fbee967"),
    ("gcm", 192, "b8d91f6c2a167befd29d9b21e5db478e64f60f39d7f663238fe533f2af2e42fb"),
    ("gmac", 192, "3a750b776c8a2ce05e5bd1e2335e45ee39562ac9dc44654751367cc116d53d0c"),
    ("ctr", 192, "9acd3a0c1535b8837696862380bd96d4c8be77ce6979637037619cfa03b1c2d3"),
    ("cbc", 192, "93c0b0f47d0c86d43e8a83358bf60bf79878fce0d8f711cdfa61cb5ce418446c"),
    ("gcm", 256, "bc8275e58141e8b1831887cdcd39751acb0eb82e24d5af280099aafc723a92b6"),
    ("gmac", 256, "0dc9fc1b7549cfba0d7699a564df04e1476b6a8dc5a26fb9ea649500beb81c40"),
    ("ctr", 256, "6b353052c6e3ab0b7d091dde5b4aba4df0b5f5f4eb6d40b0142fd001b37e26e6"),
    ("cbc", 256, "f24d5ca2111fa895a789040cb0f62b2636c487b7e01adf082c34bf6c2555334c"),
    ("block-enc", 128, "260b63c85cfcc0e380520a8981a56b48e21b82ca0efe27ded0bd3e15874710d6"),
    ("block-dec", 128, "4253ea433d1b7a5beb5636a02788cd4e0cdff28d2523630a15ec04c5b28fc9f3"),
    ("block-enc", 192, "149955d941ce7036fcb9c68f404382c8fb744a2fb7e482e2408bc7017acc7f8c"),
    ("block-dec", 192, "0444908b2279b7292f4dc104c7aa43d30fe1900afee7d77e32e496662e18a276"),
    ("block-enc", 256, "c8f97c406115ae9084ceb598adc6e5d70c5b0acde58f62572e4dfc0d3dc3f802"),
    ("block-dec", 256, "27767840296ac4b54841546e939b0c93a4f88373ad71006bf14790593c779518"),
];
/// How many lines a child prints at each key size: four services at each length, GCM's with its
/// tag, and the block calls at each of [`WIDTHS`] both ways.
const LINES: usize = 3 * (LENGTHS.len() * 5 + WIDTHS.len() * 2);

/// The widths of the raw block calls, in blocks: every width the engines have.
const WIDTHS: [usize; 5] = [1, 2, 4, 8, 16];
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

/// `N` blocks that depend on `seed`, each different from the others.
fn blocks<const N: usize>(seed: u8) -> [[u8; 16]; N] {
    core::array::from_fn(|i| {
        bytes(seed.wrapping_add(17 * i as u8), 16).try_into().expect("sixteen bytes")
    })
}

/// The block calls of `aes` at each of [`WIDTHS`], appended to `out` as `aes<bits>.<width>.
/// block-enc` (the forward call on one set of blocks) and `.block-dec` (the inverse call on
/// another), each set drawn from its width and direction.
fn block_calls<P: BlockPermutation<16>>(out: &mut String, aes: &P, bits: usize) {
    for width in WIDTHS {
        let seed = |direction: u8| 2 * width as u8 + direction;
        let mut forward = vec![[0u8; 16]; width];
        let mut inverse = vec![[0u8; 16]; width];
        match width {
            1 => {
                let mut b = blocks::<1>(seed(0));
                aes.encrypt_block(&mut b[0]);
                forward.copy_from_slice(&b);
                let mut b = blocks::<1>(seed(1));
                aes.decrypt_block(&mut b[0]);
                inverse.copy_from_slice(&b);
            }
            2 => {
                let mut b = blocks::<2>(seed(0));
                aes.encrypt_2blocks(&mut b);
                forward.copy_from_slice(&b);
                let mut b = blocks::<2>(seed(1));
                aes.decrypt_2blocks(&mut b);
                inverse.copy_from_slice(&b);
            }
            4 => {
                let mut b = blocks::<4>(seed(0));
                aes.encrypt_4blocks(&mut b);
                forward.copy_from_slice(&b);
                let mut b = blocks::<4>(seed(1));
                aes.decrypt_4blocks(&mut b);
                inverse.copy_from_slice(&b);
            }
            8 => {
                let mut b = blocks::<8>(seed(0));
                aes.encrypt_8blocks(&mut b);
                forward.copy_from_slice(&b);
                let mut b = blocks::<8>(seed(1));
                aes.decrypt_8blocks(&mut b);
                inverse.copy_from_slice(&b);
            }
            16 => {
                let mut b = blocks::<16>(seed(0));
                aes.encrypt_16blocks(&mut b);
                forward.copy_from_slice(&b);
                let mut b = blocks::<16>(seed(1));
                aes.decrypt_16blocks(&mut b);
                inverse.copy_from_slice(&b);
            }
            _ => unreachable!("a width the engines have"),
        }
        hex(out, &format!("aes{bits}.{width}.block-enc"), forward.as_flattened());
        hex(out, &format!("aes{bits}.{width}.block-dec"), inverse.as_flattened());
    }
}

/// The default engine's AES over a key of `$len` bytes, its block calls appended to `$out`.
macro_rules! block_calls {
    ($out:expr, $aes:ident, $len:literal) => {{
        let key_bytes: [u8; $len] = core::array::from_fn(|i| 0x3c ^ (i as u8).wrapping_mul(13));
        let key = KeyMaterial::<$len>::from_bytes_as_type(&key_bytes, KeyType::SymmetricCipherKey)
            .expect("a cipher key");
        block_calls($out, &$aes::new(&key).expect("an AES permutation"), $len * 8);
    }};
}

/// The child: the engine this process runs and what it computes, or that its cap was refused.
#[test]
fn the_child_prints_its_engine_and_its_outputs() {
    if std::env::var(CHILD).is_err() {
        return;
    }
    if let Some(reason) = engine_refusal() {
        println!("\nrefused={reason}");
        return;
    }
    let mut out = String::new();
    services!(&mut out, AES128Key, 16);
    services!(&mut out, AES192Key, 24);
    services!(&mut out, AES256Key, 32);
    block_calls!(&mut out, AES128Internal, 16);
    block_calls!(&mut out, AES192Internal, 24);
    block_calls!(&mut out, AES256Internal, 32);
    // On lines of their own, after the harness's `test ... ` prefix.
    println!("\nengine={}\n{out}end", engine_name());
}

/// What a child under `cap` printed: its engine and its outputs, or where the build refuses the
/// cap (another architecture's, or one below what the build declares) the reason it gave.
fn run(cap: &str) -> Result<(String, String), String> {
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
    if let Some(reason) = stdout.lines().find_map(|line| line.strip_prefix("refused=")) {
        return Err(reason.to_string());
    }
    let from = stdout.find("engine=").unwrap_or_else(|| panic!("{cap}: no engine in {stdout}"));
    let (engine, outputs) = stdout[from..].split_once('\n').expect("the engine's line");
    let outputs = &outputs[..outputs.find("\nend").expect("the end of the outputs")];
    Ok((engine.to_string(), outputs.to_string()))
}

/// The service a child's line is of: `gcm` (ciphertext and tag), `gmac`, `ctr`, `cbc`,
/// `block-enc` or `block-dec`, and its key size in bits.
fn group_of(line: &str) -> (&str, u32) {
    let label = line.split_once('=').expect("a labelled line").0;
    let mut parts = label.split('.');
    let bits = parts.next().and_then(|k| k.strip_prefix("aes")).expect("a key size");
    let service = parts.nth(1).expect("a service");
    (service, bits.parse().expect("a key size in bits"))
}

/// Each (service, key size)'s lines in `outputs`, in the order of [`PINS`].
fn groups(outputs: &str) -> Vec<((&'static str, u32), Vec<&str>)> {
    PINS.iter()
        .map(|&(service, bits, _)| {
            let lines = outputs.lines().filter(|l| group_of(l) == (service, bits)).collect();
            ((service, bits), lines)
        })
        .collect()
}

/// The SHA-256 of `lines`, each with its newline.
fn sha256_hex(lines: &[&str]) -> String {
    let mut data = Vec::new();
    for line in lines {
        data.extend_from_slice(line.as_bytes());
        data.push(b'\n');
    }
    engine_pins::sha256_hex(&data)
}

/// A line, cut to a length a failure message can carry.
fn shown(line: &str) -> String {
    if line.len() <= 160 {
        line.to_string()
    } else {
        format!("{}... ({} chars)", &line[..160], line.len())
    }
}

/// What differs from the pins in each child's outputs, with what a reader needs to find it: the
/// service, key size and engine, and the first line that differs from another child's, or the
/// child's lines for that service where every child gives the same.
fn pin_mismatches(ran: &[(&str, String, String)]) -> Vec<String> {
    let mut found = Vec::new();
    for (cap, engine, outputs) in ran {
        for ((service, bits), lines) in groups(outputs) {
            let pin = PINS.iter().find(|p| (p.0, p.1) == (service, bits)).expect("a pin").2;
            let digest = sha256_hex(&lines);
            if digest == pin {
                continue;
            }
            let mut report = format!(
                "AES-{bits} {service} under {cap} ({engine}): SHA-256 {digest}, pinned {pin}\n"
            );
            let other = ran.iter().filter(|(c, ..)| c != cap).find_map(|(c, e, o)| {
                let theirs = groups(o).into_iter().find(|(g, _)| *g == (service, bits))?.1;
                let at = lines.iter().zip(&theirs).position(|(a, b)| a != b)?;
                Some((c, e, lines[at], theirs[at]))
            });
            match other {
                Some((c, e, mine, theirs)) => {
                    report += &format!(
                        "  first line that differs\n  {cap}: {}\n  {c} ({e}): {}\n",
                        shown(mine),
                        shown(theirs)
                    );
                }
                None => {
                    for line in &lines {
                        report += &format!("  {}\n", shown(line));
                    }
                }
            }
            found.push(report);
        }
    }
    found
}

#[test]
fn every_engine_this_machine_runs_gives_the_same_bytes() {
    if std::env::var(CHILD).is_ok() {
        return;
    }
    let results: Vec<(&str, Result<(String, String), String>)> =
        ["portable", "x86-aesni", "x86-vaes", "x86-avx512", "arm64-aes", "full"]
            .into_iter()
            .map(|cap| (cap, run(cap)))
            .collect();
    let ran: Vec<(&str, String, String)> = results
        .iter()
        .filter_map(|(cap, result)| result.clone().ok().map(|(e, o)| (*cap, e, o)))
        .collect();
    // `full` is refused by no build.
    let (_, widest, expected) = ran.last().expect("the uncapped child ran");
    // Every line of every child is in one of the pinned groups, so that none escapes the pins.
    for (cap, engine, outputs) in &ran {
        assert_eq!(outputs.lines().count(), LINES, "{cap} ({engine}): lines printed");
        let grouped: usize = groups(outputs).iter().map(|(_, lines)| lines.len()).sum();
        assert_eq!(grouped, LINES, "{cap} ({engine}): lines in no pinned group");
    }

    if std::env::var(PRINT_PINS).is_ok() {
        for (cap, engine, outputs) in &ran {
            println!("PINS from {cap} ({engine}):");
            for ((service, bits), lines) in groups(outputs) {
                println!("    (\"{service}\", {bits}, \"{}\"),", sha256_hex(&lines));
            }
        }
    }
    // Every pin of every child, before the children are compared with one another, so that a
    // build with one engine is still compared with the portable one.
    let mismatches = pin_mismatches(&ran);
    assert!(
        mismatches.is_empty(),
        "outputs that differ from the portable engine's pins:\n{}",
        mismatches.concat()
    );
    let pinned = ran.len() * PINS.len();

    for (cap, engine, outputs) in &ran {
        assert_eq!(outputs, expected, "{cap} ({engine}) against full ({widest})");
    }
    // The portable engine was one of them wherever the build can select it, and it is another
    // engine than the CPU's where the CPU has one.
    let portable = ran.iter().find(|(cap, ..)| *cap == "portable");
    if let Some((_, engine, _)) = portable {
        assert_eq!(engine, "engine=portable");
    }
    // A cap at the narrowest hardware tier is run at that tier, not above it.
    if let Some((_, engine, _)) = ran.iter().find(|(cap, ..)| *cap == "x86-aesni")
        && widest != "engine=portable"
    {
        assert_eq!(engine, "engine=x86-aesni");
    }
    let case = match portable {
        Some(_) if widest != "engine=portable" => {
            "the portable engine and the CPU's compared, and both against the pins"
        }
        Some(_) => {
            "the portable engine only (no AES instructions in this build or CPU), against the pins"
        }
        None => {
            // Only a build that declares the instructions may refuse the portable cap: the cfg
            // `aes::engine_cap` declares them on, and the reason the child gave.
            let reason = results
                .iter()
                .find_map(|(cap, result)| result.as_ref().err().filter(|_| *cap == "portable"))
                .expect("the portable child either ran or was refused");
            let declared = cfg!(any(
                all(target_arch = "aarch64", target_feature = "aes"),
                all(
                    target_arch = "x86_64",
                    target_feature = "aes",
                    target_feature = "pclmulqdq",
                    target_feature = "sse4.1"
                )
            ));
            assert!(
                declared && reason.contains("below the CPU instructions this build declares"),
                "no child ran the portable engine, and the build {} the AES instructions: the \
                 portable child was refused with {reason:?}",
                if declared { "declares" } else { "does not declare" }
            );
            "the build declares the AES instructions, so no child runs the portable engine: the CPU's against the pins"
        }
    };
    println!(
        "compared {:?}; pinned {pinned}/{pinned}; {case}",
        ran.iter().map(|(cap, engine, _)| (*cap, &engine[7..])).collect::<Vec<_>>()
    );
}
