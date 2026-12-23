//! The test program of `tests/approved_mode_tests.rs`: powers on and prints the module info (the
//! module table, the module HMAC, the external crates and the toolchain record) of the
//! bouncycastle-fips it links.

use std::process::ExitCode;

use bouncycastle_fips::{module_info, power_on_self_tests};

fn main() -> ExitCode {
    if let Err(e) = power_on_self_tests() {
        eprintln!("power-on failed: {e:?}");
        return ExitCode::FAILURE;
    }
    print!("{}", module_info().expect("HMAC-SHA-512 has passed"));
    ExitCode::SUCCESS
}
