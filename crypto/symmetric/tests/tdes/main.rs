//! The Triple-DES tests, one test program. `Cargo.toml` says which tests are not in it.

mod tdes_alg_name_tests;
mod tdes_cavp_mmt_tests;
#[path = "tdes_cmac_bc-test-data.rs"]
mod tdes_cmac_bc_test_data;
mod tdes_cmac_generic_key_tests;
mod tdes_electronic_code_book_tests;
mod tdes_key_tests;
mod tdes_mode_key_tests;
mod tdes_padded_alias_tests;
mod tdes_tkw_cavp_tests;
mod tdes_tkw_reference_tests;
