//! The SM4 tests, one test program. `Cargo.toml` says which tests are not in it.

#[path = "../sm4_common/mod.rs"]
mod common;
#[path = "../common/engine_pins.rs"]
#[allow(dead_code, reason = "the driver uses `record` alone")]
mod engine_pins;
#[path = "../common/gcm_split_input.rs"]
mod gcm_split_input;
#[path = "../common/split_input.rs"]
mod split_input;

mod sm4_alg_name_tests;
mod sm4_ccm_wycheproof;
mod sm4_draft_modes_tests;
mod sm4_electronic_code_book_tests;
mod sm4_gcm_split_input_tests;
mod sm4_gcm_wycheproof;
mod sm4_kw_bc_java_tests;
mod sm4_kw_reference_tests;
mod sm4_mode_key_tests;
mod sm4_padded_alias_tests;
mod sm4_reference_tests;
mod sm4_rfc8998_tests;
mod sm4_stream_mode_alias_tests;
mod sm4_stream_mode_tests;
