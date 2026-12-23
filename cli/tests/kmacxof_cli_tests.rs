//! `kmacxof128` and `kmacxof256` refuse an output length under the 4 bytes `kmac*` refuses
//! (SP 800-185 Sec 8.4.2), before any input is read. `cli-fips/tests/fips_cli_tests.rs` checks
//! the same of the approved-mode CLI.

mod common;
use common::{run_err_silent, run_ok};

/// 32 bytes, so that the key is not what is refused in either CLI.
const KEY: &str = "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f";

#[test]
fn kmacxof_refuses_an_output_under_4_bytes() {
    for command in ["kmacxof128", "kmacxof256"] {
        for length in ["0", "1", "3"] {
            let stderr = run_err_silent(&[command, length, "--key", KEY, "-x"], b"abc");
            assert!(
                stderr.starts_with("Error: ") && stderr.contains("Sec 8.4.2"),
                "{command} {length}: {stderr}"
            );
        }
        let out = run_ok(&[command, "4", "--key", KEY, "-x"], b"abc");
        assert_eq!(out.len(), 2 * 4 + 1, "{command} 4: 4 bytes in hex and a newline");
    }
}
