//! The SP 800-108 KDF tests, one test program. `Cargo.toml` says which tests are not in it.

#[path = "../kbkdf_common/mod.rs"]
mod common;

mod kbkdf_kdf_acvp;
mod kbkdf_kdf_counter_cavp;
mod kbkdf_kdf_counter_tests;
mod kbkdf_kdf_iterated_cavp;
mod kbkdf_kdf_iterated_tests;
mod kbkdf_kdf_kmac_tests;
