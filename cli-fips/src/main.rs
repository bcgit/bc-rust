#![forbid(unsafe_code)]
// As in the full CLI (`cli/src/main.rs`): no command ends the process, and `main` exits once
// `run` has returned and dropped what the command held.
#![deny(clippy::exit)]
//! The approved-mode `bc-rust-fips`: the subcommands of the approved services of the FIPS module
//! and nothing else.
//!
//! The commands are the full `bc-rust`'s own: the `cli/src` command modules, and its clap enum
//! and dispatch (`cli/src/commands.rs`), are compiled in by path, against the `bouncycastle`
//! facade crate beside this one, which has only the crates of the module boundary. `build.rs`
//! sets `bc_approved_only`, which leaves out of those every subcommand, and every action of one,
//! that is not an approved service (cli-fips/APPROVED_MODE.md, "The approved-mode CLI"). What
//! stays here is what differs from the full CLI: the `about` text, no failure-simulating test
//! hook, and the notice below.
//!
//! Every invocation runs the FIPS 140-3 pre-operational self-tests first, before it parses its
//! arguments, and nothing else runs if they fail: `--help`, `--version` and usage errors need
//! them to pass too. Built with `--cfg bouncycastle_fips_integrity`, they are the software
//! integrity test, behind the SHA-512 and HMAC CASTs, and the binary refuses to run until its
//! binary HMAC has been written into it, with `cargo bc-fips install <program>`
//! (bc-fips-tools-rust) or with `cargo run -p bouncycastle-fips --example install_integrity_hmac
//! -- <program>` in a bc-rust checkout. Every other CAST runs at the first use of its algorithm
//! (`fips_cmd`). Built without that `cfg`
//! it has no software integrity test and is not the validated binary, and says so in one line
//! on stderr at every start ([`NO_INTEGRITY_NOTICE`]); stdout carries the command's output alone.

#[path = "../../cli/src/ascon_cmd.rs"]
mod ascon_cmd;
#[path = "../../cli/src/cbc_cmd.rs"]
mod cbc_cmd;
#[path = "../../cli/src/cbc_cs_cmd.rs"]
mod cbc_cs_cmd;
#[path = "../../cli/src/ccm_cmd.rs"]
mod ccm_cmd;
#[path = "../../cli/src/cfb8_cmd.rs"]
mod cfb8_cmd;
#[path = "../../cli/src/cfb_cmd.rs"]
mod cfb_cmd;
// The clap enum and the dispatch, shared with the full CLI; `bc_approved_only` leaves out
// every subcommand that is not an approved service.
#[path = "../../cli/src/commands.rs"]
mod commands;
#[path = "../../cli/src/ctr_cmd.rs"]
mod ctr_cmd;
#[path = "../../cli/src/ecb_cmd.rs"]
mod ecb_cmd;
#[path = "../../cli/src/eccdh_cmd.rs"]
mod eccdh_cmd;
#[path = "../../cli/src/ecdsa_cmd.rs"]
mod ecdsa_cmd;
// The errors of the commands this build leaves out go unused.
#[allow(dead_code)]
#[path = "../../cli/src/error.rs"]
mod error;
#[path = "../../cli/src/fips_cmd.rs"]
mod fips_cmd;
#[path = "../../cli/src/gcm_cmd.rs"]
mod gcm_cmd;
// The helpers of the commands this build leaves out go unused.
#[allow(dead_code)]
#[path = "../../cli/src/helpers/mod.rs"]
mod helpers;
#[path = "../../cli/src/hkdf_cmd.rs"]
mod hkdf_cmd;
#[path = "../../cli/src/kdf_cmd.rs"]
mod kdf_cmd;
#[path = "../../cli/src/kw_cmd.rs"]
mod kw_cmd;
#[path = "../../cli/src/lms_cmd.rs"]
mod lms_cmd;
#[path = "../../cli/src/mac_cmd.rs"]
mod mac_cmd;
#[path = "../../cli/src/mldsa_cmd.rs"]
mod mldsa_cmd;
#[path = "../../cli/src/mlkem_cmd.rs"]
mod mlkem_cmd;
#[path = "../../cli/src/ofb_cmd.rs"]
mod ofb_cmd;
#[path = "../../cli/src/pbkdf2_cmd.rs"]
mod pbkdf2_cmd;
#[path = "../../cli/src/rng_cmd.rs"]
mod rng_cmd;
#[path = "../../cli/src/scrypt_cmd.rs"]
mod scrypt_cmd;
#[path = "../../cli/src/sha2_cmd.rs"]
mod sha2_cmd;
#[path = "../../cli/src/sha3_cmd.rs"]
mod sha3_cmd;
#[path = "../../cli/src/slhdsa_cmd.rs"]
mod slhdsa_cmd;
#[path = "../../cli/src/xts_cmd.rs"]
mod xts_cmd;

use clap::Parser;
use commands::Subcommands;

#[derive(Parser)]
#[command(
    name = "bc-rust-fips",
    version,
    about = "The approved-mode bc-rust: only the approved services of the FIPS module",
    long_about = None,
    arg_required_else_help = true
)]
struct Cli {
    /// Read the files a command decodes (keys, IVs and nonces, seeds, private and public keys,
    /// signatures, ciphertexts, contexts, salts, IKM, AAD files), and stdin where it carries
    /// one of those, as hex text rather than raw bytes. Values given inline (--key, --iv, ...)
    /// are always hex. Without this flag a file is its raw bytes, however hex-like they look.
    #[arg(long, global = true)]
    hex_input: bool,

    #[command(subcommand)]
    subcommands: Option<Subcommands>,
}

fn main() {
    // The full CLI's stack size: the subcommand enum is parsed on this thread.
    let result = std::thread::Builder::new()
        .name("bc-rust-main".to_string())
        .stack_size(32 * 1024 * 1024)
        .spawn(run)
        .expect("failed to start CLI thread")
        .join();
    // A self-test that failed at the first use of its algorithm is reported as one, whether it
    // stopped the command by an error or by a panic.
    let result = fips_cmd::outcome(result);
    // The one exit: `run` has returned, so everything it held has been dropped by now.
    if let Err(e) = result {
        std::process::exit(e.report());
    }
}

/// The line a `bc-rust-fips` with no software integrity test writes to stderr at every start,
/// before anything else: such a binary runs every command, so only this tells it from the
/// validated one without asking `fips-info`.
const NO_INTEGRITY_NOTICE: &str = "bc-rust-fips: NOT THE VALIDATED BINARY: built without the FIPS \
     140-3 software integrity test (no `--cfg bouncycastle_fips_integrity`), for testing only; \
     build it with that cfg and write its value with `cargo bc-fips install <program>` \
     (bc-fips-tools-rust), or with `cargo run -p bouncycastle-fips --example \
     install_integrity_hmac -- <program>` in a bc-rust checkout";

fn run() -> Result<(), error::CliError> {
    // Asked of the module, not of this crate's own cfg: whether the test is among those the
    // linked module runs.
    if !bouncycastle_fips::SELF_TESTED
        .contains(&bouncycastle_fips::SelfTestedAlgorithm::SoftwareIntegrity)
    {
        eprintln!("{NO_INTEGRITY_NOTICE}");
    }
    // FIPS 140-3: the pre-operational self-tests (the software integrity test, behind the SHA-512
    // and HMAC CASTs) pass before anything else runs, argument parsing included, or nothing
    // runs: `--help`, `--version` and usage errors need them to pass too (`fips-info` alone
    // still writes its status lines, from `pre_operational`). Every other CAST runs
    // at the first use of its algorithm.
    fips_cmd::pre_operational()?;
    let cli = Cli::parse();
    helpers::set_hex_input(cli.hex_input);
    commands::dispatch(&cli.subcommands)
}

#[cfg(test)]
mod tests {
    //! The approved surface, read from the clap definition itself rather than from `--help`, so
    //! that what help does not show is seen too: positional arguments, hidden arguments and
    //! subcommands, every alias, and the values an argument accepts (a value enum's, or a
    //! restricted number's such as CCM's `--tag-len`). The binary is built from this definition,
    //! so this is what it accepts.

    use super::Cli;
    use clap::{Arg, Command, CommandFactory};
    use std::collections::{BTreeMap, BTreeSet};

    /// The values tried on an argument that names none: enough small numbers to show a range, the
    /// bounds of the integer types, and one that is not a number.
    const PROBES: &[&str] = &[
        "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16",
        "17", "24", "28", "32", "48", "64", "65", "128", "255", "256", "65536", "4294967295",
        "4294967296", "x",
    ];

    /// What `arg` accepts as a value: its possible values, in order, if clap knows them (a hidden
    /// one marked); otherwise `*` for any probe, `uint` for every number and not `x`, `a..=b`
    /// for every probe from `a` to `b` and no other, or the probes it accepts.
    fn values(sub: &Command, arg: &Arg) -> String {
        let possible = arg.get_possible_values();
        if !possible.is_empty() {
            let names: Vec<String> = possible
                .iter()
                .map(|v| {
                    let hidden = if v.is_hide_set() { "(hidden)" } else { "" };
                    format!("{}{hidden}", v.get_name())
                })
                .collect();
            return names.join("|");
        }
        let accepted: Vec<bool> = PROBES.iter().map(|v| accepts(sub, arg, v)).collect();
        let (numbers, not_a_number) = accepted.split_at(PROBES.len() - 1);
        let first = numbers.iter().position(|a| *a);
        let last = numbers.iter().rposition(|a| *a);
        match (not_a_number[0], first, last) {
            (true, _, _) if numbers.iter().all(|a| *a) => "*".to_string(),
            (false, Some(0), Some(l)) if l == numbers.len() - 1 && numbers.iter().all(|a| *a) => {
                "uint".to_string()
            }
            // A range: every probe from the first accepted to the last.
            (false, Some(f), Some(l)) if numbers[f..=l].iter().all(|a| *a) => {
                format!("{}..={}", PROBES[f], PROBES[l])
            }
            _ => {
                let listed = PROBES.iter().zip(&accepted).filter(|(_, a)| **a);
                listed.map(|(v, _)| *v).collect::<Vec<_>>().join("|")
            }
        }
    }

    /// Whether `value` for `arg` passes clap's value parsing in `sub`, a built subcommand, parsed
    /// on its own (cloning the whole command for every probe is slow). Earlier
    /// positionals are filled with a value they accept, and an error about anything but the value
    /// (a missing argument, say) counts as accepted.
    fn accepts(sub: &Command, arg: &Arg, value: &str) -> bool {
        let mut argv = vec![sub.get_name().to_string()];
        if arg.is_positional() {
            for earlier in sub.get_positionals().take_while(|p| p.get_id() != arg.get_id()) {
                let fill = earlier.get_possible_values().first().map(|v| v.get_name().to_string());
                argv.push(fill.unwrap_or_else(|| "16".to_string()));
            }
            argv.push(value.to_string());
        } else {
            let flag = match arg.get_long() {
                Some(long) => format!("--{long}"),
                None => format!("-{}", arg.get_short().unwrap()),
            };
            argv.push(format!("{flag}={value}"));
        }
        match sub.clone().try_get_matches_from(argv) {
            Ok(_) => true,
            Err(e) => !matches!(
                e.kind(),
                clap::error::ErrorKind::InvalidValue | clap::error::ErrorKind::ValueValidation
            ),
        }
    }

    /// `arg` as one line: its names (`<ID>` for a positional; short, long and every alias
    /// otherwise), `=` and what it accepts if it takes a value, and ` hidden` if it is.
    fn describe(sub: &Command, arg: &Arg) -> String {
        let mut line = if arg.is_positional() {
            format!("<{}>", arg.get_id())
        } else {
            let shorts =
                arg.get_short().into_iter().chain(arg.get_all_short_aliases().unwrap_or_default());
            let longs = arg.get_long().into_iter().chain(arg.get_all_aliases().unwrap_or_default());
            let names: Vec<String> =
                shorts.map(|s| format!("-{s}")).chain(longs.map(|l| format!("--{l}"))).collect();
            names.join(",")
        };
        if arg.get_action().takes_values() {
            line = format!("{line}={}", values(sub, arg));
        }
        if arg.is_hide_set() {
            line.push_str(" hidden");
        }
        line
    }

    /// Every subcommand of `sub`, at any depth, by its path of names (with its aliases, and
    /// ` hidden` if it is), with the description of each of its arguments.
    fn walk<'a>(
        sub: &'a Command,
        path: &mut Vec<&'a str>,
        out: &mut BTreeMap<String, BTreeSet<String>>,
    ) {
        let mut key: Vec<String> = path.iter().map(|s| s.to_string()).collect();
        if !path.is_empty() {
            let aliases: Vec<&str> = sub.get_all_aliases().collect();
            if !aliases.is_empty() {
                *key.last_mut().unwrap() += &format!(",{}", aliases.join(","));
            }
        }
        let mut key = key.join(" ");
        if sub.is_hide_set() {
            key.push_str(" hidden");
        }
        let args = sub.get_arguments().map(|a| describe(sub, a)).collect();
        assert!(out.insert(key, args).is_none());
        // clap's `help` subcommand has one child per subcommand, by name alone, to say which
        // help to print; those are not more of the surface.
        if *path == ["help"] {
            return;
        }
        for child in sub.get_subcommands() {
            path.push(child.get_name());
            walk(child, path, out);
            path.pop();
        }
    }

    /// The approved-mode CLI's whole surface, as `walk` gives it. On a thread with `main`'s
    /// stack, which parsing the subcommand enum needs.
    fn surface() -> BTreeMap<String, BTreeSet<String>> {
        std::thread::Builder::new()
            .stack_size(32 * 1024 * 1024)
            .spawn(|| {
                let mut cmd = Cli::command();
                cmd.build();
                let mut out = BTreeMap::new();
                walk(&cmd, &mut Vec::new(), &mut out);
                out
            })
            .unwrap()
            .join()
            .unwrap()
    }

    // The arguments of each kind of subcommand, as `describe` gives them, less the two that
    // every subcommand has (`COMMON`).
    const COMMON: &[&str] = &["--hex-input", "-h,--help"];
    const NONE: &[&str] = &[];
    const HASH: &[&str] = &["-x"];
    const XOF: &[&str] = &["-x", "<length>=uint"];
    const CXOF: &[&str] = &["--customization=*", "--customization-hex=*", "-x", "<length>=uint"];
    const CSHAKE: &[&str] = &[
        "-n,--function-name=*", "-s,--customization=*", "--customization-hex=*", "-x",
        "<length>=uint",
    ];
    const TUPLEHASH: &[&str] =
        &["-e,--element=*", "-s,--customization=*", "--customization-hex=*", "-x", "<length>=uint"];
    const PARALLELHASH: &[&str] = &[
        "-b,--block-size=uint", "-s,--customization=*", "--customization-hex=*", "-x",
        "<length>=uint",
    ];
    const MAC: &[&str] = &["--key=*", "-k,--key-file=*", "-v,--verify=*", "-x"];
    const GMAC: &[&str] = &[
        "--key=*",
        "-k,--key-file=*",
        "--iv,--nonce=*",
        "--iv-file,--nonce-file=*",
        "-v,--verify=*",
        "-x",
    ];
    const KMAC: &[&str] = &[
        "-s,--customization=*", "--customization-hex=*", "--key=*", "-k,--key-file=*",
        "-v,--verify=*", "-x", "<length>=uint",
    ];
    const KMAC_XOF: &[&str] = &[
        "-s,--customization=*", "--customization-hex=*", "--key=*", "-k,--key-file=*", "-x",
        "<length>=uint",
    ];
    const DIRECTION: &str = "-d,--direction=encrypt|decrypt";
    const CIPHER: &[&str] = &[DIRECTION, "--key=*", "-k,--key-file=*", "-x"];
    const CIPHER_IV: &[&str] = &[
        DIRECTION,
        "--key=*",
        "-k,--key-file=*",
        "--iv,--nonce=*",
        "--iv-file,--nonce-file=*",
        "-x",
    ];
    const XTS: &[&str] =
        &[DIRECTION, "--key=*", "-k,--key-file=*", "--tweak=*", "--data-unit-len=uint", "-x"];
    const GCM: &[&str] = &[
        DIRECTION,
        "--key=*",
        "-k,--key-file=*",
        "--iv,--nonce=*",
        "--iv-file,--nonce-file=*",
        "--aad=*",
        "--aad-file=*",
        "-x",
    ];
    const CCM: &[&str] = &[
        DIRECTION,
        "--key=*",
        "-k,--key-file=*",
        "--nonce,--iv=*",
        "--nonce-file,--iv-file=*",
        "--aad=*",
        "--aad-file=*",
        "--tag-len=4|6|8|10|12|14|16",
        "-x",
    ];
    const ASCON_AEAD: &[&str] = &[
        DIRECTION,
        "--key=*",
        "--key-file=*",
        "--nonce,--iv=*",
        "--nonce-file,--iv-file=*",
        "--aad=*",
        "--aad-file=*",
        "-x",
    ];
    const HKDF: &[&str] = &[
        "--salt=*",
        "-s,--salt-file=*",
        "--secret-salt",
        "--ikm=*",
        "-i,--ikm-file=*",
        "--additional-input=*",
        "-a,--additional-input-file=*",
        "-l,--len=uint",
        "-x",
    ];
    const ONE_STEP_KDF: &[&str] = &[
        "--ikm=*",
        "-i,--ikm-file=*",
        "--additional-input=*",
        "-a,--additional-input-file=*",
        "-l,--len=uint",
        "-x",
    ];
    // The eight HMACs the `approved` module names for PBKDF2, and no other. No argument holds
    // the salt's or the key's minimum, or the password's: `refuse_below_sp800_132_minimums` and
    // `refuse_short_password` of `pbkdf2_cmd` do. The iteration count has none, and a count of 1
    // is taken.
    const PBKDF2: &[&str] = &[
        "--prf=hmac-sha224|hmac-sha256|hmac-sha384|hmac-sha512|hmac-sha3-224|hmac-sha3-256|\
         hmac-sha3-384|hmac-sha3-512",
        "--password-file=*",
        "--salt=*",
        "-s,--salt-file=*",
        "-c,--iterations=1..=4294967295",
        "-l,--len=uint",
        "-x",
    ];
    const SCRYPT: &[&str] = &[
        "-n,--log2-n=0..=255", "-r,--r=0..=4294967295", "-p,--p=0..=4294967295",
        "--max-memory=uint", "--password-file=*", "--salt=*", "-s,--salt-file=*", "-l,--len=uint",
        "-x",
    ];
    const ECDSA: &[&str] = &[
        "<action>=keygen|pk-from-sk|check-consistency|sign|verify",
        "--skfile=*",
        "--pkfile=*",
        "--sigfile=*",
        "--deterministic",
        "-x",
    ];
    const ECCDH: &[&str] =
        &["<action>=keygen|pk-from-sk|check-consistency|agree", "--skfile=*", "--pkfile=*", "-x"];
    const RNG: &[&str] = &[
        "-l,--len=0..=4294967295",
        "--mechanism=hash|hmac|ctr",
        "--hash=sha256|sha512",
        "--cipher=aes128|aes192|aes256",
        "-x",
    ];
    const MLKEM: &[&str] = &[
        "<action>=keygen|keygen-from-seed|pk-from-sk|check-consistency|encaps|decaps",
        "--skfile=*",
        "--pkfile=*",
        "--ctfile=*",
        "-x",
    ];
    const MLKEM_HKDF: &[&str] = &[
        "<action>=encaps|decaps",
        "--skfile=*",
        "--pkfile=*",
        "--ctfile=*",
        "--salt=*",
        "-s,--salt-file=*",
        "--additional-input=*",
        "-a,--additional-input-file=*",
        "-x",
    ];
    // Verification only: the module makes no LMS or HSS key or signature.
    const LMS: &[&str] = &["<action>=verify", "--pkfile=*", "--sigfile=*"];
    const MLDSA_ACTION: &str = "<action>=keygen|keygen-from-seed|pk-from-sk|check-consistency|\
                                sign|verify|compute-mu|sign-mu|verify-mu";
    const SLHDSA_ACTION: &str = "<action>=keygen|pk-from-sk|check-consistency|sign|verify";
    // No `--allow-weak-hash`, and no hash but these four.
    const PRE_HASH: &str = "--hash=sha256|sha512|shake128|shake256";
    const MLDSA: &[&str] = &[
        MLDSA_ACTION, "--ctxfile=*", "--skfile=*", "--pkfile=*", "--sigfile=*", "--mufile=*",
        "--deterministic", "-x",
    ];
    const HASH_MLDSA: &[&str] = &[
        MLDSA_ACTION, PRE_HASH, "--ctxfile=*", "--skfile=*", "--pkfile=*", "--sigfile=*",
        "--mufile=*", "--deterministic", "-x",
    ];
    const SLHDSA: &[&str] = &[
        SLHDSA_ACTION, "--ctxfile=*", "--skfile=*", "--pkfile=*", "--sigfile=*", "--deterministic",
        "-x",
    ];
    const HASH_SLHDSA: &[&str] = &[
        SLHDSA_ACTION, PRE_HASH, "--ctxfile=*", "--skfile=*", "--pkfile=*", "--sigfile=*",
        "--deterministic", "-x",
    ];

    /// Every subcommand the approved CLI offers, by `walk`'s key, with its arguments: the
    /// reviewed allow-list. A subcommand, an alias, an argument or a value added to `cli/src`
    /// without `#[cfg(not(bc_approved_only))]` fails `the_surface_is_the_reviewed_one` until it is
    /// reviewed for approved mode and added here.
    const OFFERED: &[(&str, &[&str])] = &[
        ("aes128-cbc", CIPHER_IV),
        ("aes128-cbc-cs1", CIPHER_IV),
        ("aes128-cbc-cs2", CIPHER_IV),
        ("aes128-cbc-cs3,aes128-cts", CIPHER_IV),
        ("aes128-ccm", CCM),
        ("aes128-cfb", CIPHER_IV),
        ("aes128-cfb8", CIPHER_IV),
        ("aes128-cmac", MAC),
        ("aes128-ctr", CIPHER_IV),
        ("aes128-ecb", CIPHER),
        ("aes128-gcm", GCM),
        ("aes128-gmac", GMAC),
        ("aes128-kw", CIPHER),
        ("aes128-kwp", CIPHER),
        ("aes128-ofb", CIPHER_IV),
        ("aes128-xts", XTS),
        ("aes192-cbc", CIPHER_IV),
        ("aes192-cbc-cs1", CIPHER_IV),
        ("aes192-cbc-cs2", CIPHER_IV),
        ("aes192-cbc-cs3,aes192-cts", CIPHER_IV),
        ("aes192-ccm", CCM),
        ("aes192-cfb", CIPHER_IV),
        ("aes192-cfb8", CIPHER_IV),
        ("aes192-cmac", MAC),
        ("aes192-ctr", CIPHER_IV),
        ("aes192-ecb", CIPHER),
        ("aes192-gcm", GCM),
        ("aes192-gmac", GMAC),
        ("aes192-kw", CIPHER),
        ("aes192-kwp", CIPHER),
        ("aes192-ofb", CIPHER_IV),
        ("aes256-cbc", CIPHER_IV),
        ("aes256-cbc-cs1", CIPHER_IV),
        ("aes256-cbc-cs2", CIPHER_IV),
        ("aes256-cbc-cs3,aes256-cts", CIPHER_IV),
        ("aes256-ccm", CCM),
        ("aes256-cfb", CIPHER_IV),
        ("aes256-cfb8", CIPHER_IV),
        ("aes256-cmac", MAC),
        ("aes256-ctr", CIPHER_IV),
        ("aes256-ecb", CIPHER),
        ("aes256-gcm", GCM),
        ("aes256-gmac", GMAC),
        ("aes256-kw", CIPHER),
        ("aes256-kwp", CIPHER),
        ("aes256-ofb", CIPHER_IV),
        ("aes256-xts", XTS),
        ("ascon-aead128", ASCON_AEAD),
        ("ascon-cxof128", CXOF),
        ("ascon-hash256", HASH),
        ("ascon-xof128", XOF),
        ("concatkdf-sha256", ONE_STEP_KDF),
        ("concatkdf-sha3-256", ONE_STEP_KDF),
        ("concatkdf-sha3-384", ONE_STEP_KDF),
        ("concatkdf-sha3-512", ONE_STEP_KDF),
        ("concatkdf-sha384", ONE_STEP_KDF),
        ("concatkdf-sha512", ONE_STEP_KDF),
        ("cshake128", CSHAKE),
        ("cshake256", CSHAKE),
        ("eccdh-bp256r1", ECCDH),
        ("eccdh-bp384r1", ECCDH),
        ("eccdh-bp512r1", ECCDH),
        ("eccdh-p256", ECCDH),
        ("eccdh-p384", ECCDH),
        ("eccdh-p521", ECCDH),
        ("ecdsa-bp256r1", ECDSA),
        ("ecdsa-bp384r1", ECDSA),
        ("ecdsa-bp512r1", ECDSA),
        ("ecdsa-p256", ECDSA),
        ("ecdsa-p384", ECDSA),
        ("ecdsa-p521", ECDSA),
        ("ecdsa-secp256k1", ECDSA),
        ("fips-info", NONE),
        ("fips-self-test", NONE),
        ("hash-mldsa44", HASH_MLDSA),
        ("hash-mldsa65", HASH_MLDSA),
        ("hash-mldsa87", HASH_MLDSA),
        ("hash-slhdsa-sha2-128f", HASH_SLHDSA),
        ("hash-slhdsa-sha2-128s", HASH_SLHDSA),
        ("hash-slhdsa-sha2-192f", HASH_SLHDSA),
        ("hash-slhdsa-sha2-192s", HASH_SLHDSA),
        ("hash-slhdsa-sha2-256f", HASH_SLHDSA),
        ("hash-slhdsa-sha2-256s", HASH_SLHDSA),
        ("hash-slhdsa-shake-128f", HASH_SLHDSA),
        ("hash-slhdsa-shake-128s", HASH_SLHDSA),
        ("hash-slhdsa-shake-192f", HASH_SLHDSA),
        ("hash-slhdsa-shake-192s", HASH_SLHDSA),
        ("hash-slhdsa-shake-256f", HASH_SLHDSA),
        ("hash-slhdsa-shake-256s", HASH_SLHDSA),
        ("hkdf-sha256", HKDF),
        ("hkdf-sha384", HKDF),
        ("hkdf-sha512", HKDF),
        ("hmac-sha224", MAC),
        ("hmac-sha256", MAC),
        ("hmac-sha3-224", MAC),
        ("hmac-sha3-256", MAC),
        ("hmac-sha3-384", MAC),
        ("hmac-sha3-512", MAC),
        ("hmac-sha384", MAC),
        ("hmac-sha512", MAC),
        ("hmac-sha512-224", MAC),
        ("hmac-sha512-256", MAC),
        ("hss", LMS),
        ("kmac128", KMAC),
        ("kmac256", KMAC),
        ("kmacxof128", KMAC_XOF),
        ("kmacxof256", KMAC_XOF),
        ("lms", LMS),
        ("mldsa44", MLDSA),
        ("mldsa65", MLDSA),
        ("mldsa87", MLDSA),
        ("mlkem1024", MLKEM),
        ("mlkem1024-hkdf-sha512", MLKEM_HKDF),
        ("mlkem512", MLKEM),
        ("mlkem512-hkdf-sha256", MLKEM_HKDF),
        ("mlkem768", MLKEM),
        ("mlkem768-hkdf-sha512", MLKEM_HKDF),
        ("parallelhash128", PARALLELHASH),
        ("parallelhash256", PARALLELHASH),
        ("parallelhashxof128", PARALLELHASH),
        ("parallelhashxof256", PARALLELHASH),
        ("pbkdf2", PBKDF2),
        ("rng", RNG),
        ("scrypt", SCRYPT),
        ("sha224", HASH),
        ("sha256", HASH),
        ("sha3-224", HASH),
        ("sha3-256", HASH),
        ("sha3-384", HASH),
        ("sha3-512", HASH),
        ("sha384", HASH),
        ("sha512", HASH),
        ("sha512-224", HASH),
        ("sha512-256", HASH),
        ("shake128", XOF),
        ("shake256", XOF),
        ("slhdsa-sha2-128f", SLHDSA),
        ("slhdsa-sha2-128s", SLHDSA),
        ("slhdsa-sha2-192f", SLHDSA),
        ("slhdsa-sha2-192s", SLHDSA),
        ("slhdsa-sha2-256f", SLHDSA),
        ("slhdsa-sha2-256s", SLHDSA),
        ("slhdsa-shake-128f", SLHDSA),
        ("slhdsa-shake-128s", SLHDSA),
        ("slhdsa-shake-192f", SLHDSA),
        ("slhdsa-shake-192s", SLHDSA),
        ("slhdsa-shake-256f", SLHDSA),
        ("slhdsa-shake-256s", SLHDSA),
        ("tuplehash128", TUPLEHASH),
        ("tuplehash256", TUPLEHASH),
        ("tuplehashxof128", TUPLEHASH),
        ("tuplehashxof256", TUPLEHASH),
        ("x963kdf-sha256", ONE_STEP_KDF),
        ("x963kdf-sha384", ONE_STEP_KDF),
        ("x963kdf-sha512", ONE_STEP_KDF),
    ];

    /// The surface is exactly `OFFERED`, the program's own options (no failure hook among them)
    /// and clap's `help`, which has no arguments.
    #[test]
    fn the_surface_is_the_reviewed_one() {
        let set = |args: &[&str]| args.iter().map(|a| a.to_string()).collect::<BTreeSet<_>>();
        let mut expected: BTreeMap<String, BTreeSet<String>> = OFFERED
            .iter()
            .map(|(name, args)| (name.to_string(), set(&[*args, COMMON].concat())))
            .collect();
        expected.insert(String::new(), set(&["--hex-input", "-V,--version", "-h,--help"]));
        expected.insert("help".to_string(), BTreeSet::new());

        let surface = surface();
        let mut differences = Vec::new();
        for name in expected.keys().chain(surface.keys()).collect::<BTreeSet<_>>() {
            let (want, got) = (expected.get(name), surface.get(name));
            if want != got {
                let none = BTreeSet::new();
                let (want, got) = (want.unwrap_or(&none), got.unwrap_or(&none));
                let unreviewed: Vec<_> = got.difference(want).collect();
                let missing: Vec<_> = want.difference(got).collect();
                differences.push(format!(
                    "{name:?}: unreviewed {unreviewed:?}, missing {missing:?}{}",
                    if expected.contains_key(name) { "" } else { " (an unreviewed subcommand)" }
                ));
            }
        }
        assert!(differences.is_empty(), "{}", differences.join("\n"));
    }
}
