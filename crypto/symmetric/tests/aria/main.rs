//! The ARIA tests, one test program.

#[path = "../aria_common/mod.rs"]
mod common;

mod aria_alg_name_tests;
mod aria_bc_java_tests;
mod aria_cbc_wycheproof;
mod aria_ccm_wycheproof;
mod aria_cmac_wycheproof;
mod aria_electronic_code_book_tests;
mod aria_gcm_wycheproof;
mod aria_kisa_vectors_tests;
mod aria_kw_wycheproof;
mod aria_mode_key_tests;
mod aria_padded_alias_tests;
mod aria_reference_tests;
mod aria_rfc5794_tests;
mod aria_stream_mode_alias_tests;
mod aria_stream_mode_tests;
