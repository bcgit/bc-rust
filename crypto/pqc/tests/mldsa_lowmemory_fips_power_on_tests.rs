//! With the `fips` feature, in `pqc::mldsa_lowmemory`: the all-zero keys, a public key's decoding
//! and what the keys print never run the ML-DSA self-test; the first use of ML-DSA in the module
//! runs the SHA-3 and ML-DSA self-tests, and is admitted once they have passed; several threads
//! using it first at once all wait for the one run; on-demand re-runs pass again while ML-DSA stays
//! usable. One test in its own binary, as the self-test status is process-global.

#[path = "mldsa_fips_common/lowmemory.rs"]
mod form;
#[path = "mldsa_fips_common/mod.rs"]
mod mldsa_fips_common;
#[path = "mldsa_fips_common/power_on.rs"]
mod scenario;
