//! A real known-answer mismatch in `pqc::mldsa`, through a gate, in one process: in a build with
//! `--cfg 'bouncycastle_fips_corrupt_kat="mldsa"'` one bit of the compiled-in signature is wrong,
//! so the first use of ML-DSA runs its self-test, which fails on the comparison itself. Nothing
//! here calls `enter_error_state` or a self-test: the gate does. Empty without that `cfg`; run it
//! with `RUSTFLAGS='--cfg bouncycastle_fips_corrupt_kat="mldsa"' cargo test -p bouncycastle-pqc
//! --features fips --test mldsa_fips_corrupt_kat_tests`. Its own test binary, as the error state is
//! process-global and permanent.

#![cfg(bouncycastle_fips_corrupt_kat = "mldsa")]

#[path = "mldsa_fips_common/standard.rs"]
mod form;
#[path = "mldsa_fips_common/mod.rs"]
mod mldsa_fips_common;
#[path = "mldsa_fips_common/corrupt_kat.rs"]
mod scenario;
