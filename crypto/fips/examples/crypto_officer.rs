//! The application flow the FIPS 140-3 self-tests are designed for, from the point of view of the
//! crypto officer who builds and runs the application.
//!
//! 1. **Enable the self-tests.** The application depends on `bouncycastle-fips`, which turns on
//!    the `fips` feature of the self-tested algorithm crates and of `bouncycastle-core`: from then
//!    on every service of those algorithms in the whole program is gated on the self-tests.
//! 2. **Power on.** The first thing `main` does is `power_on_self_tests()`; if it fails, the
//!    program stops. (Without this step each self-test runs on the first use of its algorithm,
//!    and a failure surfaces as an error from whichever key constructor ran it.)
//! 3. **Use the services** as usual.
//! 4. **Re-run on demand** with `run_self_tests()`, the periodic self-test of a Security Level 1
//!    module (FIPS 140-3 IG 10.3.E); services stay usable while it runs. Restarting the program
//!    is the other way to re-run them.
//!
//! This is not a validated module; see the crate docs.
//!
//! Run it with `cargo run -p bouncycastle-fips --example crypto_officer`.

use bouncycastle_fips::{SELF_TESTED, power_on_self_tests, run_self_tests, self_test_status};

fn main() {
    print_statuses("before power-on");

    // Step 2: power on, and stop if it fails.
    if let Err(e) = power_on_self_tests() {
        eprintln!("FIPS 140-3 self-tests failed: {e:?}");
        std::process::exit(1);
    }
    print_statuses("after power-on");

    // Step 3 goes here: the application's keys and workers, created and used as usual.

    // Step 4: re-run on demand. A failure here puts the module in the error state, in which
    // every service of a self-tested algorithm refuses until the program restarts.
    if let Err(e) = run_self_tests() {
        eprintln!("FIPS 140-3 periodic self-test failed: {e:?}");
        std::process::exit(1);
    }
    print_statuses("after an on-demand re-run");
}

fn print_statuses(when: &str) {
    println!("Self-test status {when}:");
    if SELF_TESTED.is_empty() {
        println!("  (no algorithm is self-tested in this build)");
    }
    for algorithm in SELF_TESTED {
        println!("  {}: {:?}", algorithm.name(), self_test_status(*algorithm));
    }
}
