//! Nothing: this crate is its tests, of `bouncycastle-fips`'s embedded source pin against
//! `bouncycastle-fips-build` (`tests/module_table_tests.rs`) and of `bouncycastle-hybrid` keys
//! in the error state (`tests/hybrid_public_key_debug_tests.rs`,
//! `tests/mldsa_composite_public_key_debug_tests.rs`). `Cargo.toml` says why they
//! are in neither of those crates.

#![no_std]
#![forbid(unsafe_code)]
#![forbid(missing_docs)]
