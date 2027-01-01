//! The Camellia tests, one test program. `Cargo.toml` says which tests are not in it.

#[path = "../camellia_common/mod.rs"]
mod common;

mod camellia_alg_name_tests;
mod camellia_bc_java_tests;
mod camellia_cbc_wycheproof;
mod camellia_ccm_wycheproof;
mod camellia_cmac_wycheproof;
mod camellia_electronic_code_book_tests;
mod camellia_gcm_authors_tests;
mod camellia_kw_wycheproof;
mod camellia_mode_key_tests;
mod camellia_ntt_cryptrec_tests;
mod camellia_openssl_cbc_tests;
mod camellia_padded_alias_tests;
mod camellia_reference_tests;
mod camellia_rfc3713_tests;
mod camellia_stream_mode_alias_tests;
mod camellia_stream_mode_tests;
