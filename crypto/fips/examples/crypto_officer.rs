//! The application flow the FIPS 140-3 self-tests are designed for, from the point of view of the
//! crypto officer who builds and runs the application.
//!
//! 1. **Enable the self-tests.** The application depends on `bouncycastle-fips`, which turns on
//!    the `fips` feature of the self-tested algorithm crates and of `bouncycastle-core`: from then
//!    on every service of those algorithms in the whole program is gated on the self-tests.
//! 2. **Build with the software integrity test** (ELF targets): with
//!    `RUSTFLAGS="--cfg bouncycastle_fips_integrity"`, then, after any `strip`, the installer
//!    (`examples/install_integrity_hmac.rs`), which writes the program's binary HMAC into it;
//!    until it has, every service of the module is refused.
//! 3. **Power on.** The first thing `main` does is `power_on_self_tests()`; if it fails, the
//!    program stops. It runs the SHA-1, SHA-2 and HMAC self-tests, then the integrity test, then
//!    the rest. (A validated build refuses every service without this step. In any other the
//!    integrity test runs at the first use of any gated service and each CAST at the first use
//!    of its own algorithm, and a failure surfaces from whichever constructor ran it.)
//! 4. **Compare the module** with the Security Policy: `module_info()` prints the module table,
//!    the module HMAC and the toolchain that built it.
//! 5. **Use the services** as usual.
//! 6. **Re-run on demand** with `run_self_tests()`, the periodic self-test of a Security Level 1
//!    module (FIPS 140-3 IG 10.3.E); it repeats the algorithm self-tests (CASTs), and services
//!    stay usable while it runs. Restarting the program is the other way to re-run them, and the
//!    only one that repeats the integrity tests.
//!
//! This is not a validated module; see the crate docs.
//!
//! Run it with `cargo run -p bouncycastle-fips --example crypto_officer`. With the integrity test:
//!
//! ```text
//! RUSTFLAGS="--cfg bouncycastle_fips_integrity" cargo build -p bouncycastle-fips \
//!     --example crypto_officer --target-dir target/integrity
//! cargo run -p bouncycastle-fips --example install_integrity_hmac -- \
//!     target/integrity/debug/examples/crypto_officer
//! target/integrity/debug/examples/crypto_officer
//! ```

use bouncycastle_core::fips::SelfTestedAlgorithm;
use bouncycastle_digest::integrity::FAILURE_HELP;
use bouncycastle_fips::{
    SELF_TESTED, SelfTestError, module_info, power_on_self_tests, run_self_tests, self_test_status,
};

fn main() {
    print_statuses("before power-on");

    // Step 3: power on, and stop if it fails.
    if let Err(e) = power_on_self_tests() {
        eprintln!("FIPS 140-3 self-tests failed: {e:?}");
        if e == SelfTestError::KnownAnswerMismatch(SelfTestedAlgorithm::SoftwareIntegrity) {
            eprintln!("{FAILURE_HELP}");
        }
        std::process::exit(1);
    }
    print_statuses("after power-on");

    // Step 4: what to compare with the Security Policy.
    match module_info() {
        Ok(info) => print!("Module:\n{info}"),
        Err(e) => {
            eprintln!("the module HMAC cannot be computed: {e:?}");
            std::process::exit(1);
        }
    }

    // Step 5 goes here: the application's keys and workers, created and used as usual.

    // Step 6: re-run on demand. A failure here puts the module in the error state, in which
    // every gated service of the module refuses until the program restarts.
    if let Err(e) = run_self_tests() {
        eprintln!("FIPS 140-3 periodic self-test failed: {e:?}");
        std::process::exit(1);
    }
    print_statuses("after an on-demand re-run");
}

fn print_statuses(when: &str) {
    println!("Self-test status {when}:");
    for algorithm in SELF_TESTED {
        println!("  {}: {:?}", algorithm.name(), self_test_status(*algorithm));
    }
}
