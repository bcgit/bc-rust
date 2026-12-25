//! With the `fips` feature, in `pqc::mldsa_lowmemory`: a self-test failure after power-on --
//! another algorithm's, which is the only one a test outside the crate can force; the unit tests in
//! the module's `self_test` check that a wrong answer fails the ML-DSA KAT and that a failed
//! pair-wise consistency test enters the error state -- refuses every ML-DSA and HashML-DSA service
//! of the module, stops the signers and verifiers that already exist, and cannot be left by
//! re-running. The keys still print. Its own test binary, as the error state is process-global and
//! permanent.

#[path = "mldsa_fips_common/lowmemory.rs"]
mod form;
#[path = "mldsa_fips_common/mod.rs"]
mod mldsa_fips_common;
#[path = "mldsa_fips_common/failure.rs"]
mod scenario;
