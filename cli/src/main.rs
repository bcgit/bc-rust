#![forbid(unsafe_code)]
// No command ends the process: one that fails returns its error to `main`, which drops what
// the command held, secrets included, on the way out. `std::process::exit` runs no destructors.
#![deny(clippy::exit)]

mod argon2id_cmd;
mod ascon_cmd;
mod blake2_cmd;
mod blake3_cmd;
mod cbc_cmd;
mod cbc_cs_cmd;
mod ccm_cmd;
mod cfb8_cmd;
mod cfb_cmd;
mod chacha20_cmd;
mod chacha20_poly1305_cmd;
mod commands;
mod ctr_cmd;
mod ecb_cmd;
mod eccdh_cmd;
mod ecdsa_cmd;
mod ed25519_cmd;
mod ed448_cmd;
mod encoders_cmd;
mod error;
#[cfg(feature = "fips")]
mod fips_cmd;
mod frodokem_cmd;
mod gcm_cmd;
mod gcm_siv_cmd;
mod helpers;
mod hkdf_cmd;
mod kbkdf_cmd;
mod kdf_cmd;
mod kw_cmd;
mod lms_cmd;
mod mac_cmd;
mod mldsa_cmd;
mod mldsa_composite_cmd;
mod mlkem_cmd;
mod ofb_cmd;
mod pbkdf2_cmd;
mod ripemd_cmd;
mod rng_cmd;
mod rsa_cmd;
mod rsa_oaep_cmd;
mod rsasve_cmd;
mod scrypt_cmd;
mod sha1_cmd;
mod sha2_cmd;
mod sha3_cmd;
mod slhdsa_cmd;
mod sm2_cmd;
mod sm2_encryption_cmd;
mod sm3_cmd;
mod tdes2_cbc_cmd;
mod tdes2_cfb8_cmd;
mod tdes2_cfb_cmd;
mod tdes2_ctr_cmd;
mod tdes2_ecb_cmd;
mod tdes2_ofb_cmd;
mod tdes_cbc_cmd;
mod tdes_cfb8_cmd;
mod tdes_cfb_cmd;
mod tdes_ctr_cmd;
mod tdes_ecb_cmd;
mod tdes_ofb_cmd;
mod tdes_tkw_cmd;
mod tls_cmd;
mod tss1_cmd;
mod x25519_cmd;
mod x448_cmd;
mod xts_cmd;

use clap::Parser;
use commands::Subcommands;
use error::CliError;

#[derive(Parser)]
#[command(version, about, long_about=None, arg_required_else_help=true)]
struct Cli {
    /// Read the files a command decodes (keys, IVs and nonces, seeds, private and public keys,
    /// signatures, ciphertexts, contexts, salts, IKM, AAD files), and stdin where it carries
    /// one of those, as hex text rather than raw bytes. Values given inline (--key, --iv, ...)
    /// are always hex. Without this flag a file is its raw bytes, however hex-like they look.
    #[arg(long, global = true)]
    hex_input: bool,

    /// Test hook: put the module in the FIPS 140-3 error state, as a failing AES self-test would,
    /// before the pre-operational self-tests run. It can only stop the module. Those run before clap,
    /// so `fips_simulate_failure_requested` finds the flag; it is declared here so that it parses.
    /// Only with the `fips-failure-hook` feature, which this crate's tests turn on: not in an
    /// ordinary `fips` build, and never in the approved-mode build.
    #[cfg(feature = "fips-failure-hook")]
    #[arg(long, global = true, hide = true)]
    fips_simulate_failure: bool,

    #[command(subcommand)]
    subcommands: Option<Subcommands>,
}

fn main() {
    let result = std::thread::Builder::new()
        .name("bc-rust-main".to_string())
        .stack_size(32 * 1024 * 1024)
        .spawn(run)
        .expect("failed to start CLI thread")
        .join();
    // A self-test that failed at the first use of its algorithm is reported as one, whether it
    // stopped the command by an error or by a panic.
    #[cfg(feature = "fips")]
    let result = fips_cmd::outcome(result);
    #[cfg(not(feature = "fips"))]
    let result = result.expect("CLI thread panicked");
    // The one exit: `run` has returned, so everything it held, every secret included, has been
    // dropped by now.
    if let Err(e) = result {
        std::process::exit(e.report());
    }
}

/// Whether the hidden `--fips-simulate-failure` flag is among the arguments, before any `--`. Read
/// from the raw arguments because the pre-operational self-tests run before clap parses them. A false match (the
/// flag's text as another option's value) can only stop the module.
#[cfg(feature = "fips-failure-hook")]
fn fips_simulate_failure_requested() -> bool {
    std::env::args_os().skip(1).take_while(|a| a != "--").any(|a| a == "--fips-simulate-failure")
}

fn run() -> Result<(), CliError> {
    // FIPS 140-3: the pre-operational self-tests (the software integrity test, behind the SHA-512
    // and HMAC CASTs) pass before anything else runs, argument parsing included, or nothing
    // runs: `--help`, `--version` and usage errors need them to pass too (`fips-info` alone
    // still writes its status lines, from `pre_operational`). Every other CAST runs
    // at the first use of its algorithm.
    #[cfg(feature = "fips")]
    {
        #[cfg(feature = "fips-failure-hook")]
        if fips_simulate_failure_requested() {
            bouncycastle::core::fips::enter_error_state(
                bouncycastle_fips::SelfTestedAlgorithm::AES,
            );
        }
        fips_cmd::pre_operational()?;
    }
    let cli = Cli::parse();
    helpers::set_hex_input(cli.hex_input);

    commands::dispatch(&cli.subcommands)
}
