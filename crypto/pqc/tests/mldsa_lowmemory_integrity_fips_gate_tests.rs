//! In a program built with `--cfg bouncycastle_fips_integrity` whose slot the post-link tool never
//! wrote, as every test binary's is: writing a private key out as the first use of the module runs
//! the software integrity test, which fails, so nothing is written; and no service of
//! `pqc::mldsa_lowmemory` is given after it, nor is its self-test run. Empty without the `cfg`; run
//! it with `RUSTFLAGS="--cfg bouncycastle_fips_integrity" cargo test -p bouncycastle-pqc --features
//! fips --test mldsa_lowmemory_integrity_fips_gate_tests`. Its own test binary, as the error state
//! is process-global.

#![cfg(bouncycastle_fips_integrity)]

#[path = "mldsa_fips_common/lowmemory.rs"]
mod form;
#[path = "mldsa_fips_common/mod.rs"]
mod mldsa_fips_common;
#[path = "mldsa_fips_common/integrity_gate.rs"]
mod scenario;
