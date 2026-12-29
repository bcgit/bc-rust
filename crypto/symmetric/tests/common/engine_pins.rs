//! What the AES tests that hold an engine's outputs to pins share: the transcript and its
//! digest, the pin check, and the feedings and comparison of the two engine agreement files.
//! Included by path, beside `split_input.rs`.
//!
//! # The pins
//!
//! A pin is the SHA-256 of what the portable engine, `Bitsliced` with the portable GHASH, gives
//! for a test's inputs. It keeps a portable side in the builds that cannot run one beside the
//! CPU's: with `fips`, a key on `Bitsliced` is refused in a process that runs AES on the CPU's
//! instructions (`aes_fips_named_engine_tests`), and a key over `Bitsliced` in such a process
//! still hashes on the CPU's GHASH kernel where its cap allows it (`GhashPowers::new` asks
//! `aes::engine_cap::detect_self_tested`). A pin shows that an engine gives what the portable
//! one gave when the pins were made, not that either is correct: the known-answer suites anchor
//! that.
//!
//! To make them again, after a change to a test's seeds, lengths, inputs or how a message is
//! drawn, print them from a process whose engine is the portable one:
//!
//! ```text
//! BC_AES_ENGINE=portable AES_AGREEMENT_PRINT_PINS=1 ENGINE_AGREEMENT_PRINT_PINS=1 \
//!     cargo test -p bouncycastle-symmetric --test <file> -- --nocapture
//! ```
//!
//! Each test prints its entry of its file's `PINS` (`aes_engine_agreement_by_cap_tests`, which
//! reads the second variable, a table per child: take the `portable` child's). A build that
//! declares the AES instructions refuses that cap; `--no-default-features --features std`, which
//! has no `asm`, prints the same. CI's `BC_AES_ENGINE=portable` steps (`rust-build.yml`) hold the
//! portable engine to the pins on every pull request, and every other run holds its own engine
//! to them.

use crate::split_input::{Lcg, Split, first_difference};
use bouncycastle_core::traits::HashOneShot;
use bouncycastle_digest::sha2::SHA256;
use bouncycastle_symmetric::aes::hazmat::engine::DefaultEngine;
use bouncycastle_symmetric::aes::{AES128Params, engine_name};
use std::time::Instant;

/// Set, each test prints its entry of `PINS` from the portable side, and the engine agreement
/// files skip their feedings.
pub const PRINT_PINS: &str = "AES_AGREEMENT_PRINT_PINS";

/// Set, a process whose engine is the portable one runs every feeding of the engine agreement
/// files, as one running the CPU's does.
pub const FULL_FEEDS: &str = "AES_AGREEMENT_FULL_FEEDS";

/// The longest message the engine agreement files feed in a process whose engine is the
/// portable one, unless [`FULL_FEEDS`] is set: there the feedings compare the portable engine
/// with itself. The whole-message outputs and the pins are the same either way.
pub const REDUCED_UP_TO: usize = 136;

/// The piece sizes, in bytes, the odd feeding cycles through: either side of four and eight
/// blocks.
pub const ODD_SIZES: [usize; 8] = [1, 15, 17, 63, 65, 127, 129, 131];

/// The lengths either side of one, four and eight blocks, which the engine agreement files feed
/// every two-way split and, as each says, three-way splits.
pub const SHORT: [usize; 9] = [15, 16, 17, 63, 64, 65, 127, 128, 129];

/// The 128 KiB message the large split families are run on.
pub const LARGE: usize = 131_072;

/// Appends `output` to `transcript` with its length before it, as eight little-endian bytes.
pub fn record(transcript: &mut Vec<u8>, output: &[u8]) {
    transcript.extend_from_slice(&(output.len() as u64).to_le_bytes());
    transcript.extend_from_slice(output);
}

pub fn sha256_hex(data: &[u8]) -> String {
    SHA256::hash(data).iter().map(|b| format!("{b:02x}")).collect()
}

/// Where byte `at` of a transcript falls: which record, of what length, and where in it.
pub fn locate(transcript: &[u8], at: usize) -> String {
    let (mut start, mut index) = (0, 0);
    while start + 8 <= transcript.len() {
        let len = u64::from_le_bytes(transcript[start..start + 8].try_into().unwrap()) as usize;
        if at < start + 8 + len {
            return if at < start + 8 {
                format!("record {index}: the output lengths differ")
            } else {
                format!("record {index} ({len} bytes) differs at byte {}", at - start - 8)
            };
        }
        start += 8 + len;
        index += 1;
    }
    format!("the transcripts differ in length, at byte {at}")
}

/// The default engine's type without its parameters: `Hardware`, `Detected` or `Bitsliced`.
pub fn default_engine() -> &'static str {
    let name = core::any::type_name::<DefaultEngine<AES128Params>>();
    let base = name.split('<').next().unwrap_or(name);
    base.rsplit("::").next().unwrap_or(base)
}

/// Whether this process runs every feeding of the engine agreement files: where its engine is
/// not the portable one, or where [`FULL_FEEDS`] is set.
pub fn full_feeds() -> bool {
    engine_name() != "portable" || std::env::var(FULL_FEEDS).is_ok()
}

/// The general feedings of the `index`th message of a file's lengths, `len` bytes: whole, a byte
/// at a time (up to 300 bytes), random pieces, [`ODD_SIZES`] and whole-block pieces, from a
/// generator of their own so that the messages drawn do not depend on whether they are fed. In a
/// process that does not run every feeding ([`full_feeds`]) a message over [`REDUCED_UP_TO`]
/// bytes is fed whole only. For any other message `further` then adds the file's own families,
/// told whether the process runs every feeding.
pub fn splits(
    seed: u64,
    index: usize,
    len: usize,
    further: impl FnOnce(&mut Vec<Split>, bool),
) -> Vec<Split> {
    let rng = &mut Lcg(seed ^ ((index as u64 + 1) << 32) ^ len as u64);
    let mut out = vec![Split { family: "whole", pieces: vec![len] }];
    let full = full_feeds();
    if !full && len > REDUCED_UP_TO {
        return out;
    }
    if len <= 300 {
        out.push(Split { family: "bytewise", pieces: vec![1; len] });
    }
    let mut cut = |family, next: &mut dyn FnMut(usize) -> usize| {
        let (mut pieces, mut rest, mut i) = (Vec::new(), len, 0);
        while rest > 0 {
            let take = next(i).min(rest);
            pieces.push(take);
            rest -= take;
            i += 1;
        }
        out.push(Split { family, pieces });
    };
    cut("random", &mut |_| rng.between(1, 40));
    cut("odd", &mut |i| ODD_SIZES[i % ODD_SIZES.len()]);
    cut("blocks", &mut |i| 16 * [1, 3, 4, 7, 8, 9][i % 6]);
    further(&mut out, full);
    out
}

/// Runs `default` (with the feedings) and, where this build may make a key on it, `portable`
/// (whole messages only); holds the first's transcript to the second's and to its entry in
/// `pins`, and says what was compared and how long each side took. `unsplit` names the modes
/// whose messages are not fed in pieces.
pub fn compare(
    pins: &[(&str, u32, &str)],
    unsplit: &[&str],
    mode: &str,
    bits: u32,
    default: impl FnOnce() -> Vec<u8>,
    portable: Option<Box<dyn FnOnce() -> Vec<u8>>>,
) {
    let started = Instant::now();
    let default = default();
    let default_time = started.elapsed();
    let engine = default_engine();
    let mut portable_time = None;
    if let Some(portable) = portable {
        let started = Instant::now();
        let portable = portable();
        portable_time = Some(started.elapsed());
        if std::env::var(PRINT_PINS).is_ok() {
            println!("    (\"{mode}\", {bits}, \"{}\"),", sha256_hex(&portable));
        }
        if let Some(at) = first_difference(&default, &portable) {
            panic!("{mode} AES-{bits}: {engine} against Bitsliced: {}", locate(&portable, at));
        }
    }
    // With no portable side, the default engine's digest is the pin where that engine is the
    // portable one.
    if portable_time.is_none() && engine_name() == "portable" && std::env::var(PRINT_PINS).is_ok() {
        println!("    (\"{mode}\", {bits}, \"{}\"),", sha256_hex(&default));
    }
    println!(
        "{mode} AES-{bits}: {engine}, running {}, {} the pin; fed {:.1?}{}",
        engine_name(),
        if portable_time.is_some() { "against Bitsliced and" } else { "against" },
        default_time,
        portable_time.map(|t| format!(", Bitsliced whole {t:.1?}")).unwrap_or_default()
    );
    if !full_feeds() && !unsplit.contains(&mode) {
        println!(
            "{mode} AES-{bits}: feedings reduced, the engine running being the portable one; \
             {FULL_FEEDS}=1 runs them all"
        );
    }
    let pin = pins.iter().find(|p| (p.0, p.1) == (mode, bits)).expect("a pin").2;
    assert_eq!(
        sha256_hex(&default),
        pin,
        "{mode} AES-{bits} over {engine}: SHA-256 of the transcript differs from the portable \
         engine's pin ({} bytes)",
        default.len()
    );
}

/// Holds `transcript`, the reference's outputs for test `name`, to its entry in `pins`, and says
/// which reference it was and the engine the process ran. The split-input files' check: their
/// reference is `Bitsliced` without `fips` and the default engine's whole-message route with it.
pub fn check_pin(name: &str, pins: &[(&str, &str)], transcript: &[u8]) {
    let digest = sha256_hex(transcript);
    if std::env::var(PRINT_PINS).is_ok() {
        println!("    (\"{name}\", \"{digest}\"),");
    }
    let reference = if cfg!(feature = "fips") { "the default engine" } else { "Bitsliced" };
    println!("{name}: reference {reference}, running {}, against the pin", engine_name());
    let pin = pins.iter().find(|p| p.0 == name).expect("a pin").1;
    assert_eq!(
        digest,
        pin,
        "{name}: SHA-256 of the reference transcript ({reference}, {} bytes) differs from the \
         portable engine's pin",
        transcript.len()
    );
}
