//! With the `fips` feature, in `pqc::mldsa_lowmemory`: in a module that entered the error state
//! before ML-DSA was ever used, the first use is refused and runs no self-test, ML-DSA's or
//! SHA-3's. Its own test binary, as the error state is process-global and permanent.

#[path = "mldsa_fips_common/lowmemory.rs"]
mod form;
#[path = "mldsa_fips_common/mod.rs"]
mod mldsa_fips_common;
#[path = "mldsa_fips_common/failure_before_power_on.rs"]
mod scenario;
