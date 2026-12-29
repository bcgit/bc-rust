//! `pbkdf2` without `-c`/`--iterations` runs 1000 iterations, the minimum NIST SP 800-132 Section
//! 5.2 recommends, and takes a smaller count. `cli-fips/tests/fips_cli_tests.rs` checks the same
//! of the approved-mode CLI, and `test_pbkdf2.sh` the command's answers.

mod common;
use common::run_ok;

#[test]
fn the_iteration_count_defaults_to_1000() {
    let derive = |count: &[&str]| {
        let args = ["pbkdf2", "--prf", "hmac-sha256", "--salt", "73616c74", "--len", "32", "-x"];
        run_ok(&[&args[..], count].concat(), b"a password of 14")
    };
    let default = derive(&[]);
    assert_eq!(default.len(), 2 * 32, "32 bytes in hex");
    assert_eq!(default, derive(&["-c", "1000"]));
    assert_eq!(default, derive(&["--iterations", "1000"]));
    assert_ne!(default, derive(&["-c", "999"]));
    assert_ne!(default, derive(&["-c", "1"]));
}
